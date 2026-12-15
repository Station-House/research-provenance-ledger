# rpl-log-worker

The Research Provenance Ledger's sequencer (SPEC §7.1): a C2SP `tlog-tiles` log on Cloudflare
Workers, built on Cloudflare Azul's generic log Durable Objects (`generic_log_worker`, pinned to
the same rev as the workspace's other Azul crates). It signs checkpoints and per-batch receipts
with the log's composite post-quantum key (`rpl-tlog`, `rpl-sig`; SPEC D51), and its entry 0 is
the deployment's genesis. The same Worker can also sequence another tenant's log, whose leaf 0 is
opaque and whose binding and keys come from the configuration ([external-genesis
mode](#external-genesis-mode)); with no `external_genesis` block, RPL's own mode is unchanged.

**Status: in production since 2026-12-11** (`rpl-log`, [`docs/DEPLOYMENTS.md`](../../docs/DEPLOYMENTS.md)).
`wrangler.jsonc` defines a local `dev` environment and the two deployed ones, `staging` (`rpl-staging.stationhouse.ai`, a disposable log with its own throwaway
keys; deployed and verified on 2026-12-11, then torn down) and `production` (`rpl.stationhouse.ai`, origin `rpl.stationhouse.ai/log`), each with its
committed config and genesis; [`docs/DEPLOY.md`](../../docs/DEPLOY.md) is the operator's runbook.
Nothing in this repository deploys or touches a Cloudflare account. Key custody is D61's (below).

## Architecture

```text
 client ── POST /add-entry (Bearer SUBMIT_TOKEN) ──┐
 operator ─ POST /seal, /seal/nudge, /init ────────┤ (SEAL_TOKEN; straight to the Sequencer DO)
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
                │  /seal: one at a time (and one record in the pool);    │
                │   checks, signs kind 3, writes the seal floor, then    │
                │   adds the record to the pool (a detached task)        │
                │  /seal/nudge: same gate; only if size ≤ seal floor,    │
                │   adds rpl-seal-nudge/v1 <floor> to the pool           │
                │  initialize: empty log → genesis is the pool's first   │
                │  /init: runs initialize through Azul's own fetch (an   │
                │   internal path it doesn't route: 404, no append);     │
                │   reports the checkpoint's size                        │
                │  alarm every P_batch (p_batch_millis):                 │
                │   1. retry a pending receipt-batch callback            │
                │   2. sequence pool [old, new): tiles → staging,        │
                │      checkpoint (kind-1 composite) + callback record   │
                │      committed to DO storage, tiles + checkpoint → R2  │
                │   3. callback: leaf hashes from R2 hash tiles (checked │
                │      against the new root) → BatchTree → kind-2 signed │
                │      rpl-receipt-batch/v1 → receipt-batch/<old> in R2  │
                │      (create-only conditional put; an existing object  │
                │      must be exactly this batch, signature included)   │
                │   4. release metadata to waiting add-entry requests    │
                └──────────────────────────┬─────────────────────────────┘
                                           ▼
     R2 public_<name>: checkpoint, tile/<L>/..., tile/entries/..., receipt-batch/<20 digits>
     KV cache_<name>: lookup key (SHA-256 of the entry) → metadata
     Sequencer DO storage: Azul's state, and the seal floor (rpl_seal_floor)
     Cleaner DO: deletes partial tiles superseded by full ones (verifies the checkpoint with
                 the genesis log key that signed it; never reads the signing secret)
```

## Batches and seals (SPEC §7.1, D53)

The log runs in two tiers. **This Worker closes a batch every `P_batch`** (`p_batch_millis`):
each round signs a checkpoint over the new tree and, if the round took entries, one receipt
batch, so a submitter's receipt comes back within `P_batch`. A **seal** is the batch checkpoint
the operator takes every `P_seal`, gets attested (§7.2) and publishes to the checkpoint mirror
(§7.3), all **outside the Worker**. Only seals count: for clients' notion of a verified
checkpoint, for `T_ckpt` and `T_late`, and for `P_mmd` and O9a. A batch checkpoint served at
`GET /checkpoint` carries no attestation and is never verified on its own. The SPEC's hard bound
is `0 < P_batch ≤ P_seal_min`; D61 set `P_batch` = 5 s, `P_seal` = 10 min and `P_mmd` = 60 min.

**Idle rounds.** With `max_sequence_skips = 0`, Azul closes a round on every alarm, even with no
entries (and with `max_sequence_skips > 0`, every `max_sequence_skips + 1` alarms). An idle round
asks to sign byte-identical checkpoint text (same origin, size and root; no timestamp line), and
the checkpoint source returns its cached signature line without signing, so an idle round costs
no ML-DSA or SLH-DSA time and the log's signature line is identical on every idle checkpoint
(Azul's random grease lines, below, still differ). The cache is in memory; after an eviction the
first idle round signs once. Azul still does each round's storage work: it writes the staging
bundle, swaps the checkpoint and the callback record in Durable Object storage, uploads the
checkpoint to R2, and clears the callback record.

**Production `P_batch` floor (a deployment recommendation, not a SPEC value):** at least 5 s.
A non-empty round signs twice with code 1 (about 0.3 s each in wasm on a desktop V8, more on
Workers CPUs), which must fit in a round with margin; and each idle round's storage writes and
R2 upload cost about 17 000 rounds a day at 5 s, against 86 400 at 1 s. The dev value (1 s) is
for a quick local loop only. The CTO sets `P_batch` within `0 < P_batch ≤ P_seal_min`.

## Seal records (`POST /seal`, SPEC §7.2, D57)

In the timestamp-authority phase a seal's time comes only from its **seal record**: one log entry
holding the seal `S`'s checkpoint and its RFC 3161 tokens, signed with the log key under
signature kind 3. The operator takes a seal (a batch checkpoint served at `GET /checkpoint`),
fetches tokens over its canonical checkpoint text from at least `P_k_tsa` authorities, and posts
them as an `rpl-seal-request/v1` body. `rpl-tlog`'s `seal` module documentation is normative for
the three formats (`rpl-seal-request/v1`, `rpl-seal-record/v1`, the kind-3 note `rpl-seal/v1`)
and the verifier's rules; `src/seal.rs` documents the Worker's side.

The request goes straight to the Sequencer Durable Object (never through a batcher), which
admits **one seal at a time** and, before anything is appended or signed, checks that the genesis
is in the timestamp-authority phase; the body parses; `size(S)` is above the **seal floor**;
`S` names the log's origin with `0 < size(S) ≤` the current tree size; `S`'s root is the log's
root at `size(S)`, computed from the hash tiles the log has written and authenticated against
its current checkpoint (never from the request); every token is valid over `S` under the
genesis's authorities, with no authority twice, at most `|P_tsa_list|` tokens and at least
`P_k_tsa` authorities; and the record fits `max_entry_size` (computed exactly before signing).
It then signs the record (kind 3, with the log signer; the idle-checkpoint cache isn't used),
**writes the floor `size(S)` to Durable Object storage, and only then adds the record to the
pool**, and answers with the record's receipt once its round is sequenced.

**Monotonicity.** The log never holds two seal records whose sizes don't strictly increase: one
seal request runs at a time (a concurrent one is `409`, not queued), the floor is durable before
the record can be sequenced, and any later request with `size(S) ≤ floor` is `409`. The append
runs as a task detached from the HTTP request and holds a **pool latch** until the record has
left Azul's pool (sequenced, or dropped by a failed round): if the operator's request times out
or disconnects while the record waits for its round, every `/seal` stays `409` until that round
has run, so two seal records are never in one pool. If the
isolate dies between the floor write and sequencing, or the append fails, that seal is lost and
the operator takes a later, larger one: a missing seal only delays, while a duplicate would be
self-verifying evidence of misbehaviour. **`POST /add-entry` refuses any entry that starts with
`rpl-seal-record/`**, so nobody can append a copy of a valid record.

**A lost seal on an idle log (the seal nudge).** After a lost record the floor is `size(S)`; if
nothing else is appended, the log's size stays at the floor and every seal is refused with `409`,
while the entries `S` covered already have receipts and would go unsealed past `P_mmd`. The floor
rule is not relaxed. Instead:

- the `409` for `size(S) ≤ floor` carries the header **`rpl-seal-floor: <floor>`**; the gate's
  `409` (a seal or nudge in progress, or still in the pool) carries none, so the operator can tell
  them apart;
- **`POST /seal/nudge`** (the operator's `SEAL_TOKEN`, the same constant-time, fail-closed check
  as `/seal`) runs in the Sequencer under the same gate, reads the floor and the log's checkpoint
  exactly as `/seal` does, refuses with `409` unless the log's size is at most the floor (so it
  never adds entries to a log that isn't stuck), and otherwise appends one ordinary entry,
  `rpl-seal-nudge/v1\n<floor>\n` (`rpl_tlog::seal::seal_nudge_entry`), holding the pool latch
  like a seal record. It answers with the nudge's receipt. A seal of the larger tree then passes
  the floor.

A nudge isn't a seal record (it doesn't start with `rpl-seal-record/` and carries no signature):
it can't count, alarm or move the floor. If the "lost" record was in fact sequenced but the
checkpoint read was stale, a nudge only appends one harmless entry after it, and the next seal is
for a larger size. **`POST /add-entry` also refuses entries starting with `rpl-seal-nudge/`**, so
only the operator appends one. `rpl-publisher` uses the header and the nudge to recover in the
same run (its README).

**Size budget.** A record must fit one entry (65 535 bytes). With the code-1 log key the
signature line is about 16.7 KB, leaving about 48.7 KB for the tokens: six to eleven real public
tokens (4.2 to 7.6 KiB each with certificates), above `P_k_tsa ≥ 3`. One token from each of six
public authorities (37.1 KB measured) makes a record of about 54.4 KB, with 11 KB to spare.

## Records (`POST /add-record`)

A **record** (`rpl-tlog`'s `record` module, normative for the format: `rpl-record/v1`) is an
entry with a meaning readers agree on: its kind, trust tier (SPEC D68), writer, context and the
kind's fields, in one strict, canonical text of at most 1024 bytes. The first kind is
`assessment-commitment/1`: a platform's salted SHA-256 commitment to one blinded incident
assessment, appended when the assessment is submitted, so that once the incident's assessments
are revealed anyone can check that each was fixed before the reveal. It names the incident's
public slug and carries the commitment, nothing else (no assessment, no salt, no identifier of a
person or an assessment).

Records come only through `POST /add-record`, for a **writer** configured in `writers`
([Configuration](#configuration)) with its own bearer token (a Worker secret named in the
configuration): the Worker authenticates the token against every writer's in constant time,
parses the body strictly as a record (`rpl_tlog::Record::from_bytes`), checks that the record
names that writer and one of its kinds and contexts, and then sequences it exactly as
`add-entry` sequences an entry (the same receipt, headers, refusals and deduplication).
`add-entry` refuses any entry starting with `rpl-record/`, so every record in the log went
through these checks; a malformed `rpl-record/` entry in the log would be evidence against the
operator (readers classify entries with `rpl_tlog::record::classify`). The seal scan ignores
records (they are ordinary entries to it), and a record needs a seal like any other entry.
Production has one writer, `platform` (secret `WRITER_TOKEN_PLATFORM`, kind
`assessment-commitment/1`, context `stationhouse/incident-assessments/pilot-1`), called by the
platform's Worker; until that secret is set the route refuses everything. Writers are RPL's own
mode only: an external-genesis log's entries are opaque, and `/add-record` answers `404` there.

What a record proves beyond any entry (its bytes, position and seal time): that the sequencer
accepted it from the writer whose token it was given. The entry carries no signature by the
writer, so readers take the writer's identity, and the tier `platform-recorded`, on the
operator's word.

## HTTP API

| Request | Response |
|---|---|
| `POST /add-entry`, body the raw entry bytes (`application/octet-stream`), header `Authorization: Bearer <token>` | `200`, body the entry's receipt in the wire format `rpl-entry-receipt/v1` (content type `application/vnd.rpl-entry-receipt.v1`), header `rpl-leaf-index` |
| | `400`: empty, or longer than `max_entry_size` |
| | `401` with `WWW-Authenticate: Bearer`: missing or wrong token, more than one `Authorization` header, or `SUBMIT_TOKEN` unset (fails closed) |
| | `429`: the sequencer's pool is full (Azul's `RateLimited`); retry later |
| | `503` with `rpl-leaf-index` and `Retry-After`: sequenced, but the receipt batch can't be read yet; retry `GET /receipt/<index>` |
| | `503` without `rpl-leaf-index`: the sequencer or batcher failed (with batchers, a full pool also surfaces here); retry |
| | `500`: an existing batch doesn't hold this entry at the index the sequencer returned (logged with `error!`; never answered with another entry's receipt) |
| | `400` also for an entry starting with `rpl-seal-record/` (only `/seal` appends seal records), `rpl-seal-nudge/` (only `/seal/nudge` appends a nudge) or `rpl-record/` (only `/add-record` appends records); RPL's own mode only, an external-genesis log reserves no prefix |
| `POST /add-record` (RPL's own mode, any bootstrap phase), body one record (`rpl-record/v1`, `application/octet-stream`), header `Authorization: Bearer <writer token>` | `200`, body the record's receipt (`rpl-entry-receipt/v1`), header `rpl-leaf-index`, exactly as `add-entry`, including `429`, both `503`s and `500`; the same bytes again get the same receipt while the dedup cache holds them |
| | `401` with `WWW-Authenticate: Bearer`: no token, a token that is no configured writer's (the writer's secret unset or empty matches nothing), more than one `Authorization` header, a token two writers share, or a token equal to `SUBMIT_TOKEN`'s or `SEAL_TOKEN`'s value (neither credential ever opens this route) |
| | `400`: empty, longer than 1024 bytes (or `max_entry_size`), or not a record this build accepts (malformed, another format version, an unknown kind); a short reason, never echoing the body |
| | `403`: the record names another writer than the token's, or a kind or context the writer isn't configured for |
| | `404`: external-genesis mode (no records there) |
| `POST /seal` (timestamp-authority phase only), body an `rpl-seal-request/v1`, header `Authorization: Bearer <SEAL_TOKEN>` | `200`, body the seal record's receipt (`rpl-entry-receipt/v1`), header `rpl-leaf-index`, as `add-entry`; `503` with `rpl-leaf-index` if its receipt batch isn't readable yet |
| | `401`: missing or wrong token (`SUBMIT_TOKEN` doesn't open it), or `SEAL_TOKEN` unset (fails closed) |
| | `404`: the genesis isn't in the timestamp-authority phase |
| | `400`: not a well-formed `rpl-seal-request/v1` of 1 to 65 535 bytes |
| | `409` with **`rpl-seal-floor: <floor>`**: `size(S)` is not above the seal floor (a duplicate or smaller seal; on an idle log after a lost record, see `/seal/nudge`) |
| | `409` without it: another seal or nudge is in progress, the last seal record or nudge is still waiting for its sequencing round, or the log has no checkpoint yet |
| | `413`: the record would exceed `max_entry_size` |
| | `422`: another origin, `size(S)` 0 or beyond the tree, `S`'s root isn't the log's, an invalid token, an authority twice, more tokens than authorities, or fewer than `P_k_tsa` |
| | `503` without `rpl-leaf-index`: the floor couldn't be written (nothing appended), or the append failed after the floor moved (take a later seal); `500`: internal error |
| `POST /seal/nudge` (timestamp-authority phase only), empty body, header `Authorization: Bearer <SEAL_TOKEN>` | `200`, body the nudge's receipt (`rpl-entry-receipt/v1`), header `rpl-leaf-index`, as `add-entry`; `503` with `rpl-leaf-index` if its receipt batch isn't readable yet |
| | `401`: missing or wrong token, or `SEAL_TOKEN` unset (fails closed); `404`: not the timestamp-authority phase |
| | `409`: the log's size is above the seal floor (nothing to unstick), a seal or nudge is in progress or still in the pool, or the log has no checkpoint yet |
| | `413`: the nudge would exceed `max_entry_size`; `503` without `rpl-leaf-index`: the append failed (retry); `500`: internal error |
| `POST /init` (any bootstrap phase), empty body (ignored), header `Authorization: Bearer <SEAL_TOKEN>` | `200`, `text/plain`, one line: `initializing: checkpoint size 0` (the log exists and the genesis is queued; the first round hasn't run yet) or `initialized: checkpoint size <n>` (`n ≥ 1`); idempotent: a repeat call changes nothing (below) |
| | `401` with `WWW-Authenticate: Bearer`: missing or wrong token (`SUBMIT_TOKEN` doesn't open it), more than one `Authorization` header, or `SEAL_TOKEN` unset (fails closed) |
| | `503`: the sequencer couldn't be reached or couldn't initialize (its error; retry); `500`: the checkpoint couldn't be read or doesn't open under the genesis, or there is none although the sequencer reported itself initialized (a server fault, not `/seal`'s `409`; logged with `error!`). All `no-store` |
| `GET /receipt/<index>` (decimal, no leading zeros) | `200` with the same receipt bytes `add-entry` returned, `Cache-Control: public, max-age=604800, immutable` and `Access-Control-Allow-Origin: *`; `400` for a malformed index; `404` if the index isn't sequenced (checked against the checkpoint first); `503` if it is but the tail batch isn't written yet (the callback is being retried); `500` with `error!` if its batch is missing while a later batch exists (it will never be written). `404`, `503` and `500` are `no-store` |
| `GET /checkpoint` | the signed checkpoint note, `Cache-Control: no-store` |
| `GET /tile/<path>` | a C2SP `tlog-tiles` hash tile or entry bundle (`tile/entries/...`), `Cache-Control: public, max-age=604800, immutable` (full and partial tiles never change); only canonical tile paths are looked up, anything else is `404` |
| `GET /receipt-batch/<first_index, 20 digits>` | a receipt-batch object (below), immutable |

A resubmitted entry is deduplicated (the full SHA-256 of its bytes is the lookup key, in the
sequencer's memory, its storage ring buffer and the KV namespace) and gets the same receipt
bytes: the batch object is written once and never re-signed.

The `add-entry` response is `no-store`.

`SUBMIT_TOKEN` is an **interim operator gate**, not the ledger's authentication, and stays unset
in production. `SEAL_TOKEN` is the operator's own credential for `/seal`, `/seal/nudge` and
`/init`, separate from `SUBMIT_TOKEN` so a submitter can never append a seal record or a nudge.
Each writer's token (`writers[].secret`) opens only `/add-record`, and only for that writer's
records (above). All are compared the same way (constant time, over SHA-256 digests) and fail
closed.

An unset or empty one is logged at error level on every request it gates: `<name>: SUBMIT_TOKEN
is unset: …` (or `SEAL_TOKEN`), and for a writer `<name>: writer token is unset (<secret>, writer
<writer>): refusing that writer's records`, one line per unset writer. The alert Worker's kind
for the writers' line is `writer token is unset` whichever writer it names; production's
`IGNORED_KINDS` lists it and `SUBMIT_TOKEN is unset`, since both are unset on purpose there
(`SUBMIT_TOKEN` always; a writer's token when records are stopped, docs/DEPLOY.md R7) and anyone
could otherwise page the operator. A writer whose token is unset by mistake sees `401`s and alerts
on its side.

**All three must be Worker secrets, never `vars`.** The Worker reads each with workers-rs's
`Env::secret`, which in the pinned workers-rs 0.8.5 returns any string binding of that name: a
`wrangler secret` or a plaintext `vars` entry (`Secret` and `Var` are the same type there). No
`wrangler.jsonc` environment has `vars` today; one named `SUBMIT_TOKEN`, `SEAL_TOKEN` or a
writer's secret would make that token a public value of the deployment's configuration. Put
tokens only with `wrangler secret put` (or `.dev.vars` locally), and never add a `vars` entry with
such a name.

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
(Azul's pool limit, the most entries one round can take) ending at `receipt-batch/<i>`, and
treats a truncated listing without a cursor as an error. An object is at most
`MAX_BATCH_OBJECT_LEN` bytes and holds at most 2500 hashes.

**Ordering.** Azul runs the checkpoint callback after the round's tiles and checkpoint are
uploaded and **before** it releases the round's metadata to the waiting `add-entry` requests
(`generic_log_worker::log_ops::sequence_entries`). With `durable_checkpoint_callback = true` it
first commits a retry record together with the new checkpoint, and if the callback fails it
retries it at the next alarm, before sequencing anything else; the metadata is released either
way, so a failed first attempt makes `add-entry` answer `503` and the client retries
`GET /receipt/<index>`.

**Create-only, verified writes.** The callback is idempotent and can never overwrite a batch:

- if `receipt-batch/<first_index>` exists (a redelivered callback, or a restarted isolate's
  retry), it is kept only if it is exactly this round's batch: a valid kind-2 signature under the
  genesis binding and the same origin, `first_index`, `count`, root, leaf hashes, `sequenced_at`
  and `merge_deadline`; nothing is signed again;
- otherwise the batch is signed and written with an R2 conditional put (`onlyIf: {
  etagDoesNotMatch: "*" }`), which only succeeds if no object has the key; if it loses a race,
  the object now there is fetched and checked the same way;
- an object that fails the check is an error, logged with `error!`, and since the callback is
  retried before every later round, **the log stalls** rather than publish two different signed
  batches for one range: safety over liveness, by design.

The conditional put was checked against Miniflare's R2 (a second create-only put returns no
object and leaves the first); `src/batch_writer.rs` has the decision logic and its unit tests.

## Genesis as entry 0

The deployment's genesis bytes are embedded at build time (`build.rs`, below) and returned by
`LogEntry::initial_entry()`. Azul's sequencer adds the initial entry to the pool of an **empty**
log during `initialize`, which every fetch and alarm runs before touching the pool, so it is the
pool's first entry; and when it sequences index 0 it asserts that the entry is the initial entry
(`log_ops::sequence_entries`). If the first round were lost to a non-fatal error, the next
round's assertion fails and the isolate aborts (stable Rust, `panic = abort`); the Durable Object
restarts, finds the log still empty, and puts the genesis first again. So leaf 0 is the genesis
or nothing.

## Starting the log (`POST /init`)

Azul's `initialize` (create the log's size-0 checkpoint, queue the genesis on an empty log, set
the sequencing alarm) runs only from Azul's own `fetch` or `alarm`, and the alarm is first set by
`initialize`. `add-entry` reaches Azul's `fetch`; `/seal` and `/seal/nudge` don't (the Sequencer
handles them itself, and both refuse with `409` while the log has no checkpoint). So a log that
receives no `add-entry` never starts: in a first production deployment with `SUBMIT_TOKEN` unset
(`add-entry` fails closed), nothing would ever create the log, and nothing could be sealed.

**`POST /init`** (with `SEAL_TOKEN`) starts it. The Sequencer sends Azul's `fetch` an internal
request for a path Azul doesn't route (`/rpl_init`): Azul runs `initialize` first (once per
Durable Object instance, under its own mutex; it creates the log only if no checkpoint exists),
then answers the unknown path with `404`, reading no body and adding nothing to the pool. The
Sequencer then reads the log's checkpoint from the bucket, opened under the genesis as `/seal`
reads it, and answers with its size (`src/init.rs`). So `/init`:

- **appends nothing of its own**: the only entry it can cause is the genesis, queued by Azul's
  `initialize` on an empty log, which the first round sequences as entry 0;
- **is idempotent**: a repeat call finds the sequencer initialized and only reads the checkpoint
  (a new Durable Object instance initializes on its first request or alarm anyway, with or
  without `/init`);
- **bypasses no gate**: it is gated like `/seal`, never touches the seal floor or the seal gate
  (it appends no seal record or nudge), and works in every bootstrap phase (a log in any phase
  must start).

### Runbook: the first start

After the first deployment (secrets set, `SUBMIT_TOKEN` possibly unset):

1. `POST /init` answers `200` with `initializing: checkpoint size 0` (or
   `initialized: checkpoint size 1` if the first round has already run). `-i` prints the status
   line, and the header goes to curl on its standard input (`-K -`; `printf` is a shell
   builtin), so the token never appears in a process's arguments:

   ```sh
   printf 'header = "Authorization: Bearer %s"\n' "$SEAL_TOKEN" |
       curl -sS -i -X POST -K - https://<log>/init
   ```

2. Within a few `P_batch`, `GET /checkpoint` is size 1 and `POST /init` answers
   `initialized: checkpoint size 1` (repeating it is always safe).
3. The seal publisher's next run seals size 1 (a seal record covering the genesis) and makes the
   mirror's first commit; `rpl-publisher check-mirror` then verifies the mirror against the log.

A `503` means the sequencer couldn't initialize (for example a missing or wrong
`LOG_SIGNING_KEY`: see "Startup checks"); fix the cause and retry.

## Startup checks

The Sequencer refuses to start (it answers every request and alarm with an error and never signs)
unless the configuration is valid, its origin is the genesis's origin, and `LOG_SIGNING_KEY` is
one of the genesis's log keys (`rpl_tlog::LogSigner::new` enforces it). The signer is built once
per Durable Object instance (building a key runs both key generations). The Cleaner checks the
configuration too and verifies checkpoints with whichever genesis log key signed them, without
reading `LOG_SIGNING_KEY`. Both accept a genesis with any number of log keys (below). The
frontend checks the configuration and origin on every request. `build.rs` refuses to build a
Worker whose config and genesis disagree. In [external-genesis mode](#external-genesis-mode) the
same components run the same checks against the configured log instead: leaf 0's leaf hash is
the configured pin, and `LOG_SIGNING_KEY` is one of the configured keys.

## Several genesis log keys, and failover (SPEC §7.1, D61)

A genesis may pin several log keys; D61's pins two, the **active** key (the `LOG_SIGNING_KEY`
secret, with an encrypted offline backup) and a **standby** key whose private half stays
offline. The Worker signs checkpoints, receipt batches and seal records with the key in
`LOG_SIGNING_KEY`, which must be one of the genesis's (and, since the Worker loads code-1 keys
only, a code-1 key: `rpl-ops genesis` and this crate's `build.rs` refuse a genesis with a log key
of any other code, so a standby key can't turn out unusable at failover). Everything it **reads back** is checked against every genesis key, never
against the active key alone:

- **Stored checkpoints.** Azul opens the stored checkpoint when the Sequencer loads the log (its
  Durable Object copy and the bucket's) and on every Cleaner run (the bucket's), with
  `tlog_checkpoint::open_checkpoint`, which requires a valid signature from **every** verifier in
  the list it is given. So the list is built per load (`signer::GenesisCheckpointKeys`): the
  stored copies are read, and the list holds the kind-1 verifier of the one genesis key that
  signed them. Every line of a genesis key on a copy must verify, the lines must name exactly
  one genesis key, and all copies must name the same one; otherwise the load fails (fail
  closed). Lines of keys outside the genesis (and Azul's grease) never make a copy acceptable,
  and Azul still verifies the chosen key's signature itself.
- **Receipt batches** already written (a redelivered callback) are checked against the genesis
  policy (`WitnessPolicy`), so a batch the previous key signed is kept, not re-signed.
- **`/seal`'s trusted head** (the bucket's checkpoint) opens under the genesis policy too, so a
  seal works on a checkpoint the previous key signed.

**Failover.** If the active key is lost without being exposed, the operator puts the standby
key into `LOG_SIGNING_KEY` and the Worker restarts (about five minutes later, not at once: an
active Durable Object keeps its old version, and so its old key, until Cloudflare's code-update
deferral ends, 300 s by default, and the Sequencer's alarm keeps it active; `docs/DEPLOY.md`, S12,
shows how to check which key signs): it loads the checkpoint the old key signed,
and its next checkpoint, signed by the standby key, extends it under the same genesis. Receipts,
checkpoints and seal records of both keys keep verifying (`rpl-tlog` accepts every genesis key),
and the log's Durable Object logs a warning on a load whose checkpoint is another genesis key's.
`scripts/e2e.sh` runs this failover against `wrangler dev`.

**Residual: a crash in the first round after a failover.** Azul's round writes the new
checkpoint to Durable Object storage, then the round's tiles and the checkpoint to the bucket. If
the first round under the new key fails between those writes (an isolate crash, or a bucket
write error, which Azul treats as fatal), the two copies are signed by different genesis keys.
Azul opens both copies with one verifier list, and no list opens both, so the Sequencer refuses
to load (its error names which key signed which copy) and the log stalls (safety over liveness).
It takes a failover and a failure in that one round together. The runbook below recovers it.

### Runbook: recovering from that stall

**The operator does this by hand**, with `wrangler r2 object get` and `put` against the log's
bucket and `rpl-ops resign-checkpoint` on their own machine. Nothing in this repository runs it
automatically, and the Worker never repairs its storage by itself. The commands below are for
the production bucket (`--remote`); `<bucket>` is the bucket's name, `genesis.bin` the log's
genesis, and `new.key` the key now in `LOG_SIGNING_KEY` (the hex file `rpl-ops keygen` wrote:
handle it like the secret it is, mode 0600, and delete the copy when done).

In the stalled state the Durable Object holds `B_cp(M)`, the new key B's checkpoint of the
crashed round (size `M`), with that round's tiles staged beside it; the bucket still holds
`A_cp(N)`, the old key A's last checkpoint (size `N ≤ M`), and none of the round's tiles.

1. **Confirm the stall.** The Sequencer's log says "the stored checkpoint copies are signed by
   different genesis log keys: copy 0 by genesis log key `b`, copy 1 by genesis log key `a`",
   where copy 0 is the Durable Object's, signed by the new key, and copy 1 the bucket's, signed
   by the old key. Any other error (a copy that doesn't verify, a key outside the genesis, or
   the Durable Object's copy signed by the old key and the bucket's by the new one) is **not**
   this case: stop, and treat it as tampering or another fault.
2. **Fetch the bucket's checkpoint, and keep a backup:**

   ```sh
   npx wrangler r2 object get <bucket>/checkpoint --file checkpoint.stalled --remote
   cp checkpoint.stalled checkpoint.stalled.bak
   ```

3. **Re-sign it with the new key:**

   ```sh
   cargo run -p rpl-ops -- resign-checkpoint --genesis genesis.bin \
     --checkpoint checkpoint.stalled --key new.key --out checkpoint.resigned
   ```

   The command first opens the note under the genesis policy (so it must already carry a valid
   checkpoint signature of a genesis log key), then signs **that exact checkpoint text** with the
   new key (kind 1, under the genesis binding) and writes a note carrying the new key's
   signature line alone. It refuses a note that doesn't open, a key outside the genesis or not
   of code 1, and any change to the text. It prints the size and which genesis key signed the
   input: check that the input is the old key's and that its size is the last one published
   before the failover. **Re-signing a tree head that is already published can't equivocate:**
   `B_cp(N)` states the same origin, size and root that `A_cp(N)` already did, byte for byte, so
   it adds no tree state; it only changes which genesis key vouches for it.
4. **Put the re-signed note back as the bucket's checkpoint**, with the metadata Azul writes
   checkpoints with:

   ```sh
   npx wrangler r2 object put <bucket>/checkpoint --file checkpoint.resigned \
     --content-type 'text/plain; charset=utf-8' --cache-control no-store --remote
   ```

5. **Let the Sequencer reload** (its next alarm or request does). Both copies now open under the
   new key alone. If the crashed round was idle (`N = M`), the two copies state the same tree and
   the load goes on as usual. If not (`N < M`), Azul's load sees the bucket's copy behind, replays
   the staged tiles of round `M` to the bucket, uploads the Durable Object's `B_cp(M)` as the
   bucket's checkpoint, checks the edge tiles, and replays the round's pending receipt-batch
   callback. Then check that `GET /checkpoint` is signed by the new key at size `M` or more, that
   `POST /add-entry` answers with receipts again, and that the publisher's next `seal-once` and
   `check-mirror` pass.
6. **Hard prohibitions:**
   - **Never roll back the Durable Object's checkpoint** (to the bucket's older copy, or to
     anything else). `B_cp(M)` is the log's committed state: the round's entries may already
     have been answered with their leaf indices, and a rolled-back log that grows again can sign
     a second, different tree of a size it has already signed: equivocation.
   - **Never copy the Durable Object's newer checkpoint to the bucket without the staging
     replay.** Azul's load would then find the two copies equal, skip the replay, and the bucket
     would serve `B_cp(M)` without the tiles of `[N, M)`. Re-sign only the bucket's own older
     checkpoint, as above, and let Azul's load bring the bucket forward.
   - Never edit a checkpoint by hand, or re-sign anything but the bucket's current checkpoint
     with this command.

`scripts/e2e.sh` simulates this stall locally (it puts the old key's checkpoint back into the
local bucket after the failover) and runs steps 2 to 5 against `wrangler dev`.

**Not covered.** A compromised key, active or standby, still needs a new log and genesis (SPEC
§21): every genesis key verifies indefinitely, and the Worker can't revoke one.

## Configuration

`config.<DEPLOY_ENV>.json`, read and validated by `build.rs` (`src/config.rs` documents every
field). The values in `config.dev.json` are **development values only**; `config.staging.json` and
`config.production.json` carry D61's (`docs/DEPLOY.md` justifies each), and a unit test checks
both against their geneses on every run:

| Field | Meaning | Dev value | Staging and production |
|---|---|---|---|
| `name` | Log name: DO names, bindings `public_<name>` (R2) and `cache_<name>` (KV). **Never change it on a deployed log**: the Sequencer is the Durable Object of this name, so a new name is a new, empty log | `dev` | `staging`, `production` |
| `origin` | Origin line and key name; must equal the genesis's | `rpl-dev.example/log` | `rpl-staging.stationhouse.ai/log`, `rpl.stationhouse.ai/log` |
| `logging_level` | Worker log level | `info` | `info` |
| `p_mmd_millis` | `P_mmd` in ms: `merge_deadline = sequenced_at + P_mmd` | `60000` | `3600000` (60 min, D61) |
| `p_batch_millis` | `P_batch` in ms (D53): Azul's `sequence_interval`; `0 < P_batch ≤ P_seal_min` | `1000` (dev only; production floor above) | `5000` (D61) |
| `max_sequence_skips` | Azul's partial-tile skips | `0` | `0` |
| `sequence_skip_threshold_millis` | Azul's skip threshold | `null` | `null` |
| `max_entry_size` | Largest entry (1 to 65 535) | `65535` | `65535` |
| `num_batchers` | Azul's Batcher DOs (0: direct to the sequencer) | `0` | `0` |
| `max_batch_entries` | Azul's batcher batch size | `256` | `256` (unused without batchers) |
| `batch_timeout_millis` | Azul's batcher timeout | `100` | `100` (unused without batchers) |
| `clean_interval_secs` | Cleaner period | `60` | `600` |
| `location_hint` | DO location hint (honoured when the Durable Object is first created) | `null` | `wnam` (the CTO's region, the buckets' location too; final once created) |
| `test_only_hooks` | **TEST-ONLY** hooks for `scripts/e2e.sh` (default `false`). The hook code exists only in a build with the `test-only-hooks` cargo feature (only the `dev` wrangler environment's build enables it), and `build.rs` refuses a config that sets this without it. They take effect only if the embedded genesis also pins nothing but TEST-ONLY authorities (`test-only-tsa-…`, as `rpl-ops dev-setup --test-only-tsa-dir` writes): `POST /seal` with `rpl-test-only-drop-seal-record: 1` then moves the floor and drops the record, as a crash before its round would. A real log's genesis names real authorities, so they stay off. `scripts/e2e.sh` builds with `.dev/config.json`, a copy of this file with the hooks on | `false` | `false` |
| `writers` | The writers that may append records through `POST /add-record` (default none: the route refuses everything); below | one, as production's | `platform` |

`writers` is a list of `{ "name", "secret", "kinds", "contexts" }`: the writer's name, which its
records must carry (`[a-z][a-z0-9-]{0,31}`); the **name** of the Worker secret holding its token
(`[A-Z][A-Z0-9_]*`; the token itself is never in the config); the record kinds it may append (each
one this build knows, today only `assessment-commitment/1`); and the contexts it may append them in
(each a valid record context). The build and every startup refuse a list with an invalid name,
kind or context, an empty or repeated kind or context, two writers with the same name or the same
secret, a secret named `LOG_SIGNING_KEY`, `SUBMIT_TOKEN` or `SEAL_TOKEN`, or any writer in
external-genesis mode. Every committed config (dev, staging and production) has the one writer
`platform`, secret `WRITER_TOKEN_PLATFORM`, kind `assessment-commitment/1`, context
`stationhouse/incident-assessments/pilot-1`; a unit test checks it. Adding a writer, kind or
context is a config change and a redeploy; until a writer's secret is set
(`wrangler secret put WRITER_TOKEN_PLATFORM -e production`), its requests are refused.

Two rules about the tokens' **values** hold at request time (the config holds only secret
names, so the build can't check them): a token that is the value of two writers' secrets opens
neither (`401`, logged: give each writer its own token), and a token equal to `SUBMIT_TOKEN`'s or
`SEAL_TOKEN`'s value opens no writer (`401`, logged), so neither credential ever opens
`/add-record`, even if an operator reused its value for a writer. Generate every writer's token
fresh (docs/DEPLOY.md, "Deploying records to production").

`external_genesis` (absent in every committed config) switches the Worker to [external-genesis
mode](#external-genesis-mode).

Not configurable: deduplication is always on; Azul's pool limit (2500 entries per round) is a
constant of `generic_log_worker`.

`P_seal` isn't a Worker setting: sealing (attestation and mirroring) happens outside the Worker
(above), in `rpl-publisher-worker`'s cron. D61 set `P_batch` = 5 s, `P_seal` = 10 min,
`P_seal_max` = 15 min and `P_mmd` = 60 min (SPEC Appendix A).

## External-genesis mode

A deploy-time mode for running this Worker as **another tenant's log** (`rpl_tlog::composite`
names the pattern: a log on this crate with its own genesis record as leaf 0, its own context
prefix and key-ID domain). It is selected by an `external_genesis` block in the configuration;
without one, nothing below applies and RPL's mode is byte-for-byte what it was.

```json
{
    "name": "tenant",
    "origin": "log.tenant.example/log",
    "...": "the other fields as in RPL's mode",
    "external_genesis": {
        "pin": "<64 lowercase hex: SHA-256(0x00 ‖ leaf 0)>",
        "context_prefix": "tenant/tlog/1/",
        "key_id_domain": "tenant/key/1",
        "log_keys": [{ "alg": 1, "public_key": "<standard base64>" }]
    }
}
```

What changes:

- **Leaf 0 is opaque bytes**, embedded at build time as RPL's genesis is (`genesis.<DEPLOY_ENV>.bin`,
  1 to 65 535 bytes) and never parsed. Its `tlog-tiles` leaf hash must be `pin`: `build.rs`
  refuses to build, and every component refuses to start, on a mismatch.
- **The origin is the configuration's** (an RPL genesis's origin rule: 1 to 128 bytes of
  printable ASCII other than `+`, not starting with `/`).
- **Signatures are bound by `LogBinding::new(context_prefix, key_id_domain, origin, pin)`**:
  checkpoints, receipt batches, the Sequencer's and the Cleaner's checkpoint verifiers. The
  prefix is printable ASCII (no spaces) ending with `/`, with at least one byte other than `/`,
  and neither it nor RPL's `stationhouse/rpl/1/` may be a prefix of the other, so no signature
  of another tenant can be read as RPL's (unit tests show both directions fail). The key-ID
  domain is non-empty printable ASCII (no spaces) and not RPL's `stationhouse/rpl-key/1`, a
  second separation inside every signed message. The context string stays within 255 bytes.
- **The keys are the configuration's**: at least one, each of code 1 (the only code the Worker
  signs with), no duplicates or shared signed-note key IDs, and none whose signed-note key ID
  under the origin collides with one of Azul's grease lines (as `rpl-ops genesis` refuses for
  RPL: generate keys after the origin is fixed). `LOG_SIGNING_KEY` must be one of them; any of
  them may sign, so failover works as in RPL's mode (above), with the configured keys in place
  of the genesis's. **One exception:** the stall-recovery runbook's `rpl-ops resign-checkpoint`
  reads an RPL genesis and signs under RPL's binding, so it can't recover an external-genesis
  log stalled by a crash in the first round after a failover; such a log needs a re-signing
  tool for its own binding (the same steps, with the configured binding and keys).
- **The policy is Unattested**: no witnesses (`k = 0`), no timestamp authorities. So there are no
  seal records: `POST /seal` and `POST /seal/nudge` answer `404`. `POST /init` works as in RPL's
  mode (`SEAL_TOKEN`).
- **Entries are opaque**: `add-entry` (behind `SUBMIT_TOKEN`) accepts any 1 to `max_entry_size`
  bytes, including RPL's reserved `rpl-seal-record/` and `rpl-seal-nudge/` prefixes, which mean
  nothing to another tenant; validating entries is the tenant's job. Deduplication, receipts,
  tiles, checkpoints and consistency are as in RPL's mode.
- `test_only_hooks` is refused (the hooks need a TEST-ONLY RPL genesis).

**Building one.** The tenant keeps its configuration, leaf 0 and wrangler configuration in its
own repository; none of them belongs here. Point `RPL_EXTERNAL_DIR` (absolute, or relative to
this crate) at a directory holding `config.<DEPLOY_ENV>.json`, `genesis.<DEPLOY_ENV>.bin` and
`wrangler.jsonc`, and build this crate with that `DEPLOY_ENV`:

```sh
RPL_EXTERNAL_DIR=/abs/path/to/tenant/log DEPLOY_ENV=tenant-production worker-build --release
```

`build.rs` then reads the configuration and leaf 0 from that directory, refuses a configuration
there that isn't in external-genesis mode, and runs the placeholder check (`REPLACE_WITH_<ENV>_`)
on that directory's `wrangler.jsonc`. To keep RPL's own deployments safe from a stale value in the
operator's shell, `RPL_EXTERNAL_DIR` is refused with `DEPLOY_ENV=dev` and for every `DEPLOY_ENV`
this crate has a `config.<DEPLOY_ENV>.json` for (`dev`, `staging`, `production`), and this
crate's own deployed environments must be in RPL's mode. The overrides `RPL_CONFIG_FILE` and
`RPL_GENESIS_FILE` stay dev-only. The tenant's `wrangler.jsonc` names its own Worker, Durable
Object bindings and migration (as `env.production` here has them), R2 bucket
(`public_<name>`) and KV namespace (`cache_<name>`), and runs this crate's build from its
directory, for example:

```jsonc
{
    "name": "tenant-log",
    "main": "<path to this crate>/build/worker/shim.mjs",
    "build": {
        "cwd": "<path to this crate>",
        "command": "RPL_EXTERNAL_DIR=<absolute path to this directory> DEPLOY_ENV=tenant-production worker-build --release"
    }
    // ... routes, limits, observability, kv_namespaces, r2_buckets, durable_objects, migrations
}
```

(relative paths in a wrangler configuration are relative to that file). `worker-build` writes to
this crate's `build/`, so build one Worker at a time from one checkout.

**Tests.** Unit tests cover every check above (`config::tests::external`), the signer and the
Cleaner under a configured binding, and the separation from RPL's binding.
`scripts/e2e-external.sh` runs the Worker under `wrangler dev` with a throwaway opaque leaf 0 and
throwaway keys, and verifies receipts, checkpoints and tiles with a binding built independently
from the configuration's values and `WitnessPolicy::from_parts` (a reader's shape), then a
failover to the second key and the refusal of a key the configuration doesn't list.

## Building and running locally

Stable Rust with the `wasm32-unknown-unknown` target, Node, and the crate's pinned wrangler
(`npm ci` here; `package.json` and `package-lock.json`). `worker-build` 0.8.5 is installed by the
wrangler build command if missing, as in Azul.

```sh
cargo run -p rpl-ops -- dev-setup --dir crates/rpl-log-worker   # dev key, genesis, .dev.vars
# or, to try POST /seal with TEST-ONLY tokens (see below):
#   cargo run -p rpl-ops -- dev-setup --dir crates/rpl-log-worker --force \
#     --test-only-tsa-dir crates/rpl-tlog/tests/fixtures/tsa
cd crates/rpl-log-worker
npm ci
RPL_GENESIS_FILE=.dev/genesis.bin npx wrangler -e dev dev       # local only (Miniflare)
./scripts/e2e.sh                                                # the end-to-end test
```

- **Config and genesis selection.** `build.rs` embeds `RPL_CONFIG_FILE` if set (relative to
  this crate), else `config.<DEPLOY_ENV>.json`, and `RPL_GENESIS_FILE` if set, else
  `genesis.<DEPLOY_ENV>.bin`. The two overrides are for local development only: a build for any
  `DEPLOY_ENV` but `dev` refuses while either is set, so a deployed log always embeds its
  committed config and genesis. The committed `genesis.dev.bin` (from `genesis.dev.json`) is a
  **build-only** genesis: nobody holds its log key, so a Worker built from it refuses to sign; it
  exists so the workspace builds and lints without a local setup. `rpl-ops dev-setup` writes a
  fresh key and matching genesis to `.dev/` and `.dev.vars`, all gitignored. The dev genesis is in
  the timestamp-authority phase with three **placeholder** authorities (`dev-placeholder-1` to
  `-3`, one CA pin each, zero but for the last byte, since a genesis needs distinct pins), so
  `/seal` refuses every token; with `--test-only-tsa-dir` it pins the **TEST-ONLY** fixture
  authorities of `rpl-tlog`'s tests instead, by their issuing CAs (`ca/*.cer` in that
  directory), whose signing keys are committed, and
  `cargo run -p rpl-tlog --example test_only_seal_request -- <checkpoint file> a,b,c` mints a
  TEST-ONLY seal request over a checkpoint fetched from `GET /checkpoint` (post it with
  `Authorization: Bearer $SEAL_TOKEN`). Never use either for a real log. `.dev.vars` holds
  `LOG_SIGNING_KEY`, `SUBMIT_TOKEN` and `SEAL_TOKEN`; to try `POST /add-record` locally, add
  `WRITER_TOKEN_PLATFORM=<a token>` to it (`scripts/e2e.sh` does). Genesis
  format 3 (`rpl-tlog` 0.6.0: timestamp authorities pinned by issuing CA); regenerate
  `genesis.dev.bin` with
  `cargo run -p rpl-ops -- genesis --params crates/rpl-log-worker/genesis.dev.json --out
  crates/rpl-log-worker/genesis.dev.bin --force`.
- **Transitive dependencies.** `rpl-tlog` depends on `rpl-tsa`, so the Worker's build includes
  the `RustCrypto` crates `rsa`, `p384`, `x509-cert` and `der`. `POST /seal` uses them in the
  timestamp-authority phase: the Sequencer verifies every token of a seal request
  (`rpl_tlog::SealRequest::check_for_append`, through `rpl_tsa::verify_token_with_pin_kind`
  under the genesis's pin kind: issuing CAs for format 3). Only a build
  for a witnessed-phase-only log could do without them (behind an `rpl-tlog` feature, if the
  bundle size ever matters).
- **Stable Rust, `panic = abort`.** Azul builds with `--panic-unwind` and legacy exception
  handling, which need nightly. This crate builds on stable without them: a panic aborts the
  isolate, and the Durable Objects recover from their storage (Azul's sequencer is built to
  reload its state).
- `scripts/e2e.sh` regenerates the dev keys and genesis (pinning the TEST-ONLY authorities and
  two log keys: the active one in `.dev.vars` and a TEST-ONLY standby one in
  `.dev/test-only-standby.vars`, `rpl-ops dev-setup --test-only-standby-key`), starts
  `wrangler dev` with fresh state in a temporary directory, runs
  `cargo test -p rpl-log-worker --test e2e -- --ignored` (with `SUBMIT_TOKEN` and `SEAL_TOKEN`
  from `.dev.vars`, and a fresh `WRITER_TOKEN_PLATFORM` it adds there for the dev writer), and
  stops wrangler. The record part checks `/add-record`'s `401`s (no token, a wrong one,
  `SUBMIT_TOKEN`, `SEAL_TOKEN`), `400`s and `403`s, a record's receipt opening under the genesis
  for its leaf hash, the same bytes again getting the same leaf and receipt, and `add-entry`'s
  refusal of the `rpl-record/` prefix; records sit before and between the seals, and the scan
  counts the same seals with no alarm. First, though, **the first start**: on separate fresh
  state with `SUBMIT_TOKEN` removed from `.dev.vars` (a first production deployment), it checks
  that `add-entry` is `401`, `/seal` and `/seal/nudge` are `409` and nothing starts the log, that
  `/init` is `401` without `SEAL_TOKEN` (with `SUBMIT_TOKEN`, or two headers), that two
  concurrent `/init` calls start it, that the first round sequences exactly the genesis (size 1,
  leaf 0 the genesis with its pin, its receipt opening) and that repeat calls append nothing;
  then the seal publisher Worker seals size 1 into an empty fake mirror (one commit), the next
  trigger is idle, and `rpl-publisher check-mirror` verifies that mirror against the log. The
  main run also checks `/init`'s gate and idempotence on the running log. The seal part posts TEST-ONLY seals (auth, refusals,
  two concurrent requests for one size giving one record, the floor and its `rpl-seal-floor`
  header, `add-entry`'s refusal of the record's bytes and of the nudge prefix) and verifies the
  records through `rpl-tlog` once a later checkpoint covers them; it checks `/seal/nudge`'s auth
  and its refusal on a log that isn't stuck. Then the seal publisher's end-to-end test
  (`crates/rpl-publisher`, `tests/e2e.rs`) runs against the same Worker: its CLI takes a real
  seal with TEST-ONLY authorities served by the test on loopback, mirrors it to a temporary
  directory, re-verifies the mirror, and checks that a second run is a no-op; then, with the
  TEST-ONLY hook, it loses a seal on the idle log and checks that one `seal-once` run recovers
  with a nudge and completes the seal and the mirror. Last, the **failover**: entries, receipts,
  a checkpoint and a mirrored seal under the active key A; then the script stops wrangler, puts
  the standby key B into `.dev.vars`, and restarts wrangler on the same local state; the test
  checks that checkpoints are now B's, that A's checkpoint and receipts (as saved, and as the
  Worker serves them again) and B's new receipts verify, that a seal under B is mirrored on top
  of A's (the publisher proves B's checkpoint extends A's mirrored head), and that the
  publisher's scan from genesis counts both eras' seals with no alarm. Then **the runbook**:
  with wrangler stopped, the script puts A's older checkpoint back as the local bucket's
  `checkpoint` (a crash in the first round under B, simulated), restarts, and checks that the
  sequencer refuses to load (every `add-entry` is `503`, and its error names the two copies'
  keys); then it runs the runbook's steps 2 to 5 (`wrangler r2 object get`,
  `rpl-ops resign-checkpoint` with B, `wrangler r2 object put`, all `--local`), restarts, and
  checks that the log carries on under B and that a seal is mirrored on top of the earlier ones
  with no alarm. The script puts key A back in `.dev.vars` when it exits.

## Security notes

- **What the sequencer trusts.** The Workers runtime and its isolation of secrets; its Durable
  Object storage (checkpoint, staging, dedup ring, callback record, seal floor) and the R2 bucket it writes;
  the embedded config and genesis (fixed at build time); the runtime's `crypto.getRandomValues`
  for hedged signing (a failing random source panics rather than sign without randomness); and
  Azul's `generic_log_worker` at the pinned rev. It doesn't trust what it reads back from R2 to
  build a batch: the leaf hashes are checked against the checkpoint root it just signed. Clients
  trust none of this: they verify receipts and checkpoints against the genesis.
- **`SUBMIT_TOKEN` is interim**: one shared bearer token, compared in constant time (over SHA-256
  digests), failing closed when unset. It gates who may submit; it says nothing about what an
  entry means. It stays unset in production.
- **Writer tokens** (`POST /add-record`): one bearer token per configured writer, each a Worker
  secret of its own, compared in constant time against every writer's (no early exit), failing
  closed when unset; a token opens only its writer's records, in its kinds and contexts. Whoever
  holds a writer's token can append that writer's records (the entry carries no writer
  signature), so the token is as sensitive as the writer's word in the log. The production
  writer's caller is the platform's Worker, through a Cloudflare service binding.
- **Key custody (SPEC D61).** The composite secret key is a Worker secret (`LOG_SIGNING_KEY`, hex
  of `SigningKey::to_bytes()`, code 1), read only by the Sequencer, with an encrypted offline
  backup and a standby key pinned at genesis (above); for dev it lives in `.dev.vars`
  (gitignored, mode 0600). The Worker never logs it; its decoded copies are zeroized once the
  `SigningKey` (which zeroizes itself) is built, but the runtime keeps the secret string in the
  isolate's JS heap, outside the Worker's control. Whoever controls the Cloudflare account can
  sign (SPEC §21, "Hosted log key").
- **Nothing in this repository deploys** or touches a Cloudflare account; the operator runs
  `docs/DEPLOY.md`.
- Signing cost: a code-1 signature takes about 0.3 s in wasm on V8 (`rpl-sig`'s benchmarks), and
  each non-empty round signs twice (checkpoint and batch, both code 1 under D51); idle rounds
  sign nothing (cached). See the production `P_batch` floor above.

## Grease signature lines

Azul's checkpoint signing (`generic_log_worker::log_ops::sign_checkpoint`) adds two **grease**
signature lines to every checkpoint, as C2SP `signed-note` recommends, so clients must ignore
unknown signatures: one under the name `grease.invalid`, and one under **the log's origin** with
a random key ID from a fixed set of 256 (`SHA-256("grease\n" ‖ b)[:4]` for a byte `b`) and random
bytes. So `rpl_tlog::WitnessPolicy::open` puts the origin in `ignored_signers()` on **every**
checkpoint; monitors must not alarm on that. `invalid_signers()` stays empty (the e2e test checks
it). Because a log key whose signed-note key ID fell in that set would collide with the grease
line, `rpl-ops` refuses such keys (`keygen` and `dev-setup` generate again; `genesis` rejects
one).

## Attribution

The Durable Object classes and the frontend entrypoint follow the shape of Azul's `ct_worker`
(Copyright (c) 2025 Cloudflare, Inc., BSD-3-Clause), noted in each file; everything else is
Azul's code used as a dependency.

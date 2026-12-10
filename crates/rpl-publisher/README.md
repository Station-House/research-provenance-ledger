# rpl-publisher

The Research Provenance Ledger's **seal publisher** for the timestamp-authority phase (SPEC
§7.1 Seals, §7.2, §7.3, D57, D59). Every `P_seal` the host runs one `seal_once`, which:

1. reads the checkpoint mirror's head `H` and the log's checkpoint `S`, and checks that `S`
   extends `H` (a consistency proof from the log's tiles);
2. scans every entry of `S` from leaf 0 with `rpl-tlog`'s `SealScanner` (any alarm stops the
   run) and finds the latest counted seal;
3. mirrors `S` first if the mirror doesn't yet cover that seal's record (a run that stopped
   after appending a record is completed here);
4. stops (`idle`) unless some entry at or above the latest counted seal's size isn't itself a
   seal record;
5. fetches RFC 3161 tokens over `S` from the configured authorities, concurrently, each with a
   fresh nonce, each verified under that authority's own genesis pins, at least `P_k_tsa` of
   them, fitted to the record's size budget;
6. posts them to the sequencer's `POST /seal` with `SEAL_TOKEN` (a refusal is reported, never
   retried) and checks the receipt;
7. polls (bounded) for a checkpoint `M` covering the record, checks that `M` extends `H` and
   `S`, rescans every entry of `M` from leaf 0, and requires the record to be exactly the one
   requested and to **count**;
8. only then mirrors `M`.

The crate documentation (`src/lib.rs`) has the full safety argument: the mirror never receives a
fork or a checkpoint whose seal record didn't count, a second run without new entries does
nothing, and a crash at any step is safe and completed by the next run.

**Status: local development only. Nothing is deployed**, and nothing here calls a real
timestamp authority in a test.

## Host-agnostic

Where the publisher runs (a Cloudflare Cron Worker, a scheduled CI job, a VM) and where the
mirror lives (a Git repository, an R2 bucket, both) are not decided, so the library does all its
I/O through traits:

| Trait | What the host supplies |
|---|---|
| `Http` | `get(url, max_len)` and `post(url, content_type, headers, body, max_len)`, returning the status, headers and body; must cap the body, never follow redirects, and never log headers |
| `Clock` | `now_ms()` and `sleep_ms(ms)` (the core's timeouts and polling) |
| `Entropy` | random bytes for the RFC 3161 nonces (`OsEntropy` uses `getrandom`, on wasm32 too) |
| `Mirror` | `head()`, `history()` and an atomic, compare-and-swap `publish(update)` that re-checks the consistency proof (`mirror::check_update`) |

The library depends on no runtime, network stack or filesystem and builds for
`wasm32-unknown-unknown` (`cargo build --target wasm32-unknown-unknown -p rpl-publisher --lib`).
The `native` feature adds `native::ReqwestHttp` (rustls, no redirects, hard size caps),
`native::TokioClock`, the directory-backed `DirMirror`, and the CLI. A Worker host would
implement the four traits over `fetch`, `Date.now`/`scheduler.wait`, `crypto.getRandomValues` and
R2; none of that is built here.

## The CLI (`native`)

```sh
cargo run -p rpl-publisher --features native -- seal-once --config publisher.toml
cargo run -p rpl-publisher --features native -- check-mirror --config publisher.toml
```

One run per invocation: the host's scheduler runs `seal-once` every `P_seal`. There is no daemon
loop. `check-mirror` re-verifies every mirrored checkpoint against the log (each note opens under
the genesis, the log's checkpoint extends every one, the log's scan raises no alarm, and each
covers a counted seal record); it reads only.

### Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success: sealed, caught up, or idle (`check-mirror`: the mirror verifies) | nothing |
| 1 | Usage or configuration error (including a missing `SEAL_TOKEN`) | fix the configuration |
| 2 | Transient: the network, an authority, too few valid tokens, the log unavailable, polling exhausted | nothing; the next run retries |
| 3 | The sequencer refused the seal (`409`, `422`, …) | a lone `409` is expected (a concurrent run, or a seal lost after the floor moved, which clears once the log grows); repeated `409`s or any `422` need an operator |
| 4 | **Safety alarm**: a fork or rollback against the mirror, tiles that don't match a signed root, a scan alarm, a seal record that doesn't count or isn't the one requested, a bad receipt | page a person; nothing was mirrored, and every later run stops the same way until it is resolved |
| 5 | The mirror couldn't be read or written, or refused the update | check the mirror's storage |

### Configuration

TOML; relative paths are relative to the file's directory. `SEAL_TOKEN` comes from the
environment, never from the file.

```toml
log_url = "https://log.example"        # https, or http to localhost / 127.0.0.1 / [::1] only
origin = "log.example/rpl"             # must be the genesis's origin
genesis_file = "genesis.bin"           # the log's genesis entry (format 2)
mirror_dir = "mirror"                  # the DirMirror directory
seal_token_env = "SEAL_TOKEN"          # optional; the variable holding the seal token

[options]                              # all optional; the defaults are shown
tsa_timeout_ms = 10000                 # per authority request (all are asked concurrently)
http_timeout_ms = 30000                # per request to the log
poll_interval_ms = 1000                # between polls for the checkpoint covering the record
poll_attempts = 60                     # the bound on those polls
max_entry_size = 65535                 # the sequencer's max_entry_size: the record's budget
tile_concurrency = 16                  # tile requests in flight

[[authority]]                          # one per authority to ask; at least P_k_tsa
name = "..."                           # exactly as in the genesis's P_tsa_list
url = "http://..."                     # its RFC 3161 endpoint
```

Every configured name must be in the genesis's `P_tsa_list`, at most once, and at least
`P_k_tsa` must be configured. Tokens are logged in the genesis's authority order.

**Example only (not configuration in code):** the six public authorities whose tokens
`crates/rpl-tsa` checked against D51 on 2026-12-10, one per organisation (D55); the names are
illustrative and must match whatever the deployed genesis lists:

```toml
[[authority]]
name = "digicert"
url = "http://timestamp.digicert.com"
[[authority]]
name = "sectigo"
url = "http://timestamp.sectigo.com"
[[authority]]
name = "globalsign"
url = "http://timestamp.globalsign.com/tsa/r6advanced1"
[[authority]]
name = "microsoft"
url = "http://timestamp.acs.microsoft.com"
[[authority]]
name = "certum"
url = "http://time.certum.pl"
[[authority]]
name = "identrust"
url = "http://timestamp.identrust.com"
```

RFC 3161 is normally plain HTTP: tokens are signed, verified under the genesis pins, and carry
the request's nonce. The log URL must be HTTPS (outside loopback) because the seal token travels
to it.

## The size budget

A seal record is one log entry of at most the sequencer's `max_entry_size`. The record's exact
length is computed before sending (`SealRequest::record_len`, for the longest signature among the
genesis's log keys). While it would not fit and more than `P_k_tsa` tokens remain, the publisher
drops the **largest** token, the later one in the genesis's order on a tie, and reports each drop;
it never drops below `P_k_tsa` (then nothing is sent, exit code 2). With the code-1 key the six
example authorities' tokens (37.1 KB measured) make a 54.4 KB record, which fits.

## The mirror format (`DirMirror`)

```text
<dir>/checkpoints/<size>   one signed checkpoint note per mirrored checkpoint, immutable
<dir>/checkpoint           the head: a copy of the largest entry
```

`<size>` is the tree size, zero-padded to 20 decimal digits; each file is the note exactly as the
log served it. Entries are created with a no-overwrite hard link after an fsync, and the head copy
is replaced by rename; the largest entry is authoritative, so a crash between the two leaves a
readable head. Every entry extends every smaller one (proven from the log's tiles, and re-checked
by the mirror before writing). Nothing else may be in `checkpoints/`. A Git working tree or a
bucket sync can sit on top of the directory; run one publisher per directory at a time.

Under D49 an operator-hosted mirror is a residual (SPEC §7.3, §21): it lets returning clients
detect a rewrite of what they pinned, nothing more.

## Tests

- `tests/offline.rs`: `seal_once` against an in-memory sequencer (`rpl-tlog`'s `MemLog`) behind a
  mock `Http`, with TEST-ONLY authorities (`rpl-tlog`'s fixture keys and token builder, included
  by path from `crates/rpl-tlog/tests/common/tsa.rs`; nothing of them ships): the happy path;
  idempotence; each authority failure (timeout, garbage, wrong nonce, wrong imprint, unpinned
  certificate, HTTP error); fewer than `P_k_tsa`; the size budget; `409` and `422`; a lost seal
  under the floor; a mirror head on another branch; a rollback; `M` inconsistent with the mirror;
  a record that doesn't count; a bad checkpoint signature; a crash before mirroring; bounded
  polling; configuration checks.
- `tests/dir_mirror.rs`: the layout, atomic publishing, immutability, an interrupted publish, and
  every refusal.
- `tests/e2e.rs` (ignored; `crates/rpl-log-worker/scripts/e2e.sh` runs it): the CLI seals a
  `wrangler dev` sequencer with TEST-ONLY authorities served by the test on loopback, the mirror
  re-verifies, and a second run is a no-op.

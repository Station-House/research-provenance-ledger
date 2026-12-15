# rpl-publisher

The Research Provenance Ledger's **seal publisher** for the timestamp-authority phase (SPEC
§7.1 Seals, §7.2, §7.3, D57, D59). Every `P_seal` the host runs one `seal_once`, which:

1. reads the checkpoint mirror's head `H` (and rewrites the mirror's readers' copy of it if a
   crash left it missing or stale) and the log's checkpoint `S`, and checks that `S` extends `H`
   (a consistency proof from the log's tiles);
2. scans every entry of `S` with `rpl-tlog`'s `SealScanner` (any alarm stops the run) and finds
   the latest counted seal: from leaf 0, or, with a saved scan state (`--state`), resumed from
   the last saved scan, reading only the entries after it (below); with a store, the state at
   `H` is saved once the scan reaches it clean;
3. mirrors `S` first if the mirror doesn't yet cover that seal's record (a run that stopped
   after appending a record is completed here);
4. stops (`idle`) unless some entry at or above the latest counted seal's size isn't itself a
   seal record;
5. fetches RFC 3161 tokens over `S` from the configured authorities, concurrently, each with a
   fresh nonce, each verified under that authority's own genesis pins, at least `P_k_tsa` of
   them, fitted to the record's size budget;
6. posts them to the sequencer's `POST /seal` with `SEAL_TOKEN` (a refusal is reported, never
   retried, except the one floor recovery below) and checks the receipt;
7. polls (bounded) for a checkpoint `M` covering the record, checks that `M` extends `H` and
   `S`, scans `M` by resuming the scan of `S` (the same verdicts as a scan from leaf 0, reading
   only the entries after `S`), and requires the record to be exactly the one requested and to
   **count**;
8. only then mirrors `M`.

The crate documentation (`src/lib.rs`) has the full safety argument: the mirror never receives a
fork or a checkpoint whose seal record didn't count, a second run without new entries does
nothing, and a crash at any step is safe and completed by the next run.

### Resuming the scan from saved state

A seal scan must read every entry of the log, from the genesis, to know which seal records count
(SPEC §7.2, D59). Without saved state each run reads the whole log once (the scan of `M` resumes
the run's own scan of `S`), so the cost grows with the log. `seal_once_with_state` (the CLI's
`seal-once --state <file>`) keeps the scan's progress between runs in a `ScanStateStore`
(`rpl-tlog`'s `SealScanState`, `rpl-seal-scan-state/v1`: the verifier's versions, the policy's
digest, the log's binding, the checkpoint scanned, the floor and each counted seal's size and
leaf index), so a
run reads only the entries appended since the last, plus the bundle holding the latest seal
record, which it re-verifies:

- the resumed scan has **exactly the verdicts of a scan from leaf 0** (`rpl-tlog` checks this at
  every split point of its test logs): a verdict depends only on the floor and the counted sizes,
  which the state carries, and the log's own roots, proven against the new checkpoint;
- a state is saved **only for a checkpoint the mirror holds**, from a complete scan of it with
  no alarm: the mirror's head `H` once the scan reaches it clean (before any token is fetched),
  `S` once a catch-up has mirrored it, and `M` once it is mirrored. Nothing past an error or an
  alarm is ever saved: a token failure, a refused seal, an alarm in the scan of `M` or a mirror
  failure leaves the state at `H`, and a log with an alarm before `H` is scanned in full every
  run. With an empty mirror nothing is saved until the first checkpoint is mirrored. A failed
  save is a warning;
- a state that can't be read (a load failure) stops the run (transient, exit 2) rather than
  scanning from leaf 0, which on a large log one run may not finish;
- no state, an undecodable state, a state of another log, another verifier
  (`rpl-tlog` or `rpl-tsa` upgraded) or another policy (other keys, authorities, pins or
  `k_tsa`), a state above the mirror's head or with an empty mirror, or a latest seal that
  doesn't re-verify: a scan from leaf 0, reported on stderr (`scan state: not used (...); full
  scan`), never an alarm (the store is the publisher's own);
- a log checkpoint that doesn't extend the saved head is a **safety stop** (exit 4), never a
  fallback: the saved head is a checkpoint the log signed, an earlier run verified and the
  mirror held. Since it is at most the mirror's head, which the log must extend anyway, a stale
  checkpoint read behaves exactly as without state (a rollback against the mirror only if it is
  below the mirror's head).

The state file is trusted like the configuration: whoever can rewrite it can make a resumed scan
count what a full scan wouldn't. Keep it where only the publisher writes. `check-mirror` never
reads it and always scans from leaf 0: it is the audit.

### The rolling audit

A host whose runs are bounded (a Worker's CPU time and subrequests) can't scan a large log from
leaf 0 in one run, so it can't audit its saved state that way. `audit_step` does that scan in
steps: each step reads against the log's current checkpoint, at most `AuditBounds::max_entries`
entries (a multiple of 256, so no bundle is read twice), at most `max_seal_records` seal records
and about `max_tile_fetches` tile fetches, and returns its progress (`AuditState`) for the host to
keep **apart from** the saved state. A cycle pins its target (the saved state's head when it
starts), so a busy log can't starve it. Every step proves that the log extends the target and the
audit's progress (a fork or rollback is a safety stop at once, as is any scan alarm); at the
target, the counted seals below it must equal the saved state's (and the whole state, if the
saved head is still the target), else `PublishError::AuditMismatch`, a safety stop. The host
authenticates both objects (`worker_state`), so whoever can write its storage without the key
can't make the audit agree with a forged state.

### A seal lost after the sequencer's floor moved

The sequencer writes its seal floor before a record enters its pool; if the record is then lost
and the log stays idle, every seal of that size is refused (`409`) while the entries it covered
already have receipts. The sequencer's `409` for `size(S) ≤ floor` carries
`rpl-seal-floor: <floor>`. On that refusal (and only when `size(S) ≤ floor`), `seal_once`
recovers **in the same run, at most once, never in a loop**:

1. it re-reads `GET /checkpoint`, which must extend `S` (a rollback or fork is a safety stop,
   exit 4, and no nudge is sent); if the log has grown past the floor, that checkpoint is `S'`;
2. otherwise it posts `POST /seal/nudge` **once** (the sequencer appends one ordinary entry,
   `rpl-seal-nudge/v1\n<floor>\n`, only while the log's size is at most the floor) and polls
   `GET /checkpoint` (bounded by `poll_attempts`) for a size above the floor: `S'`;
3. `S'` must extend `S`; steps 2 to 8 then run again with `S'` (it must extend `H` and pass the
   scan; fresh tokens; the same verification of `M`), and the seal and the mirror complete in the
   same run (`recovered:` in the CLI's output), within the entries' merge deadlines rather than a
   `P_seal` later.

A second refusal stops the run (exit 3); no checkpoint past the floor in time is transient (exit
2), and the next run seals the larger tree. A nudge is not a seal record: it can't count, alarm
or move the floor. If the "lost" record was in fact sequenced (a stale checkpoint read), the nudge
only adds one ordinary entry after it, the run counts that record (catching the mirror up), and
the next seal is for a larger size: no alarm.

**Status:** the library runs in production inside `crates/rpl-publisher-worker` (since
2026-12-11), and the native CLI is the operator's (`check-mirror`, the bootstrap); nothing here
calls a real timestamp authority in a test.

## Host-agnostic

The first deployment runs the publisher as a Cloudflare Cron Worker that mirrors to a Git
repository (D61); the library stays independent of that choice (a scheduled CI job, a VM, an R2
mirror), so it does all its I/O through traits:

| Trait | What the host supplies |
|---|---|
| `Http` | `get(url, max_len)` and `post(url, content_type, headers, body, max_len)`, returning the status, headers and body; must cap the body, never follow redirects, and never log headers |
| `Clock` | `now_ms()` and `sleep_ms(ms)` (the core's timeouts and polling) |
| `Entropy` | random bytes for the RFC 3161 nonces (`OsEntropy` uses `getrandom`, on wasm32 too) |
| `Mirror` | `head()`, `history()` and an atomic, compare-and-swap `publish(update)` that re-checks the consistency proof (`mirror::check_update`) |
| `ScanStateStore` (optional) | `load()` and an atomic `save(bytes)` of the saved seal scan state, and `event(…)` to log what a run did with it (`NoScanState`: none; `FileScanState`: one file) |

The library depends on no runtime, network stack or filesystem and builds for
`wasm32-unknown-unknown` (`cargo build --target wasm32-unknown-unknown -p rpl-publisher --lib`).
The `native` feature adds `native::ReqwestHttp` (rustls, no redirects, hard size caps),
`native::TokioClock`, the directory-backed `DirMirror`, the file-backed `FileScanState`, and the
CLI. A Worker host would implement the four required traits (plus, optionally,
`ScanStateStore`) over `fetch`, `Date.now`/`scheduler.wait`, `crypto.getRandomValues` and R2;
none of that is built here.

## The CLI (`native`)

```sh
cargo run -p rpl-publisher --features native -- seal-once --config publisher.toml [--state <file>]
cargo run -p rpl-publisher --features native -- check-mirror --config publisher.toml
umask 077
cargo run -p rpl-publisher --features native -- bootstrap-worker-state \
    --config publisher.toml --state-prefix rpl-publisher/ --out <dir> --state-key-file <key file>
```

`bootstrap-worker-state` is for the seal publisher Worker (`crates/rpl-publisher-worker`): with
`mirror_dir` a clean `git clone` of the GitHub mirror, it runs the whole `check-mirror` against it
and the log, then writes the Worker's `mirror-tip` (the clone's `HEAD` and the head's size) and
`scan-state` (the state at the mirror's head of the same scan from leaf 0) into `<dir>`,
authenticated with the Worker's `STATE_HMAC_KEY` for the keys under `--state-prefix`, and prints
the `wrangler r2 object put` commands. The key comes from `--state-key-file` (at most 4096 bytes;
preferred, as nothing then reaches the shell's history or the process's environment), else from
the environment variable `STATE_HMAC_KEY`; either way exactly one trailing `\n` or `\r\n` is
dropped and nothing else, the rule the Worker applies to its secret
(`worker_state::key_material`). It refuses a clone that isn't clean (`git status`, untracked and
ignored files included), and never overwrites a file in `<dir>`. Use it for a first deployment on a
mirror that isn't empty, after clearing a safety latch, and after an upgrade that changes the
scan's verifier (so the Worker never scans a large log from leaf 0 in one invocation).

With `--state <file>`, `seal-once` keeps its seal scan's progress in that file (written to a
temporary file, synced and renamed over it, then the directory synced; its directory must
exist), and prints what it did with it on stderr (`scan state: resumed at size …`,
`scan state: saved at size …`, or `scan state: not used (…); full scan`). Without it, every run
scans from leaf 0, as before.

One run per invocation: the host's scheduler runs `seal-once` every `P_seal`. There is no daemon
loop. `check-mirror` re-verifies every mirrored checkpoint against the log (each note opens under
the genesis, the log's checkpoint extends every one, the log's scan raises no alarm, and each
covers a counted seal record), and checks that the head copy `<dir>/checkpoint` is byte-identical
to the largest entry; it reads only and creates nothing.

The configuration file's parsing is the library's (`rpl_publisher::file_config`), shared with the
relying party's verifier (`crates/rpl-verify`), which reads the same file; `check_mirror_scan`
is `check-mirror`'s verification keeping its scan and the log's entries, which that verifier
reads records from.

`mirror_dir` must exist: neither command creates it, so a mistyped or unmounted path is an error
(exit 5), never a new, empty mirror. `seal-once` creates `checkpoints/` in it on the first run;
`check-mirror` requires both.

### Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success: sealed (including after a floor recovery, printed as `recovered:`), caught up, or idle (a repaired head copy is printed as `repaired:`); `check-mirror`: the mirror verifies | nothing |
| 1 | Usage or configuration error (including a missing `SEAL_TOKEN`, and any option out of range, for both commands; for `bootstrap-worker-state`, a key missing, unreadable, over 4096 bytes in a file, or short, a clone that isn't clean, or an existing output file) | fix the configuration |
| 2 | Transient: a saved scan state that can't be read (`--state`), the network, an authority (each one's failure is printed), too few valid tokens, the log unavailable (`429`, `5xx`), polling exhausted, no checkpoint past the seal floor in time, an unauthenticated tile (`unauthenticated tile:`, `PublishError::TileRead`: a tile that doesn't authenticate against the log's signed root or a malformed entry bundle; any party on the path can corrupt a tile, so it is no evidence about the log) | nothing; the next run retries. **Page on consecutive exit-2 runs**: while runs keep failing, receipted entries stay unsealed and can pass `P_mmd`, so a persistent transient failure is an operator alert. A persistent `TileRead` won't clear by itself: the log serves tiles as immutable, so caches (a CDN, a proxy) keep a corrupted copy, and an operator must find and purge it (or check the log's storage) before `P_mmd` passes |
| 3 | The sequencer refused the seal (a `4xx`: `409`, `422`, `401`, …) or the nudge | a lone `409` is expected (a concurrent run); a `409` after a floor recovery, repeated `409`s, or any `422` need an operator |
| 4 | **Safety alarm**: a fork (tiles authenticated against the log's signed root that show another root at the mirror head's size) or rollback against the mirror, a fork or rollback against the saved scan state, a scan alarm, a seal record that doesn't count (with the reason) or isn't the one requested, a bad receipt, a head copy that matches no mirrored entry (or exists with no entries: `seal-once` refuses to overwrite it, `check-mirror` reports it) | page a person; nothing was mirrored after the alarm (a run's step-4 catch-up may have mirrored a fully verified `S` before it), and every later run stops the same way until it is resolved |
| 5 | The mirror couldn't be opened (a missing directory), read or written, refused the update, or is locked by another run; `check-mirror`: also a head copy that is missing or an earlier entry (an interrupted publish) | check the mirror's storage; a stale head copy is repaired by the next `seal-once` |

### Configuration

TOML; relative paths are relative to the file's directory. `SEAL_TOKEN` comes from the
environment, never from the file.

```toml
log_url = "https://log.example"        # https, or http to localhost / 127.0.0.1 / [::1] only
origin = "log.example/rpl"             # must be the genesis's origin
genesis_file = "genesis.bin"           # the log's genesis entry (format 3, or 2)
mirror_dir = "mirror"                  # the DirMirror directory
seal_token_env = "SEAL_TOKEN"          # optional; the variable holding the seal token

[options]                              # all optional; the defaults are shown
tsa_timeout_ms = 10000                 # per authority request (all are asked concurrently)
http_timeout_ms = 30000                # per request to the log
poll_interval_ms = 1000                # between polls for the checkpoint covering the record
poll_attempts = 60                     # the bound on those polls
max_entry_size = 65535                 # the sequencer's max_entry_size: the record's budget
tile_concurrency = 16                  # tile requests in flight (1 to 256)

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
readable head, and the next `seal-once` (even an idle one) rewrites the copy. A copy that is
missing or an earlier entry is all a crash can leave; any other copy (byte-identical to no entry,
or present with no entries) is never overwritten: every write refuses it and `seal-once` stops
with exit 4, leaving it for a person. Every entry extends
every smaller one (proven from the log's tiles, and re-checked by the mirror before writing).
Nothing else may be in `checkpoints/`. A Git working tree or a bucket sync can sit on top of the
directory.

**Concurrency.** Every write takes an exclusive advisory lock on `<dir>/.rpl-publisher.lock`
(`flock` / `LockFileEx`, through the `fs4` crate) without waiting, and re-reads the head under it,
so two overlapping runs can never both move the head: the second is refused (exit 5) and the head
never regresses. Temporary files (`<dir>/.rpl-publisher-tmp-<random>`) are removed if a write
fails, and any left by a crash are removed by the next writer under the lock. Neither file is part
of the format; a sync should ignore both (for example in `.gitignore`).

Under D49 an operator-hosted mirror is a residual (SPEC §7.3, §21): it lets returning clients
detect a rewrite of what they pinned, nothing more.

## Tests

- `tests/offline.rs`: `seal_once` against an in-memory sequencer (`rpl-tlog`'s `MemLog`) behind a
  mock `Http`, with TEST-ONLY authorities (`rpl-tlog`'s fixture keys and token builder, included
  by path from `crates/rpl-tlog/tests/common/tsa.rs`; nothing of them ships): the happy path;
  idempotence; each authority failure (timeout, garbage, wrong nonce, wrong imprint, unpinned
  certificate, HTTP error); fewer than `P_k_tsa`; the size budget; `409` and `422`; a mirror head
  on another branch; a rollback; `M` inconsistent with the mirror; a record that doesn't count; a
  bad checkpoint signature; a crash before mirroring; bounded polling; configuration checks.
- `tests/recovery.rs`: the floor recovery: an idle log nudged and sealed in one run; a log that
  grew (no nudge); a nudge answered `409`; a second floor refusal (no loop); no checkpoint past the
  floor in time; nudge refusals; no or a malformed floor header; the stale-checkpoint race (no
  alarm); a fork between `S` and `S'`; a rollback or same-size fork seen at the re-read (no
  nudge sent); the nudge's `rpl-leaf-index` checks.
- `tests/verification.rs`: `POST /seal`'s `503` receipt polling and its bound, `rpl-leaf-index`
  checks, status classes, an oversize response; each way the entry at the receipt can fail to be
  the requested record; bad receipts; an uncounted record's reason; a scan alarm; a corrupt tile (a read fault);
  a catch-up and a seal in one run; entries between `size(S)` and the record; an empty log; a
  failing entropy source.
- `tests/scan_state.rs`: `seal_once_with_state` step by step against `seal_once` on an identical
  log: the same outcomes and mirror, the saved state always that of a scan from leaf 0 of the
  mirror's head, and resumed runs never reading an entry bundle below the saved head and the
  latest seal (counted on the mock's tile fetches). Nothing saved past `H` on a token failure, a
  refused seal, a mirror failure at step 8 (and the next run catches up, `CaughtUp`, as without
  state) or an alarm at step 7; an idle run saves at `H`; the floor recovery resumes. A saved
  head on another branch than the mirror and a tampered saved root stop (safety); a stale
  checkpoint below `H` is a rollback and one at `H` is idle, as without state; a tampered tile on
  the resumed path is `TileRead`, never a fork; nothing saved after an alarm; an undecodable
  state, another log's, verifier's or policy's state, one above the mirror's head
  or with an empty mirror, and a latest seal that doesn't re-verify mean a full scan; a load
  failure stops the run (transient); a failed
  save is reported, not fatal. `src/file_state.rs`'s unit tests: a missing file, a round trip,
  no temporary file left, an oversized file, a missing directory, a path naming no file, and a
  temporary file the save didn't create is left alone.
- `tests/tile_auth.rs`: a tampered tile in the head proof (`TileRead`, exit 2, never a fork; the
  next run seals), a fork with intact and with tampered tiles, `check-mirror` over a tampered
  tile. `src/log.rs`'s unit test: the same tampered tile is `TileRead` in each of
  `prove_extends`, the scan and `entries`, and a malformed bundle is too.
- `tests/check_mirror.rs`: an entry without a seal, out-of-order entries, a head that isn't the
  largest, a forked entry, a stale, missing or foreign head copy, options out of range;
  `check_mirror_scan` reports what `check_mirror` does and serves the log's entries and each
  one's first counted seal.
- `tests/dir_mirror.rs`: the layout, atomic publishing, immutability, an interrupted publish, every
  refusal, the writers' lock (held lock, overlapping writers on threads), the head repair after a
  crash through an idle `seal_once`, a foreign head copy (never overwritten, exit 4) and one with
  no entries, opening (and concurrent first opens), and stale temporary files.
- `tests/native_http.rs`: `ReqwestHttp` against loopback servers: redirects returned, never
  followed (the token never reaches the target); the cap on an announced length and on a chunked
  body; a timeout; transport errors without the URL.
- `tests/cli.rs`: exit 5 for a missing mirror directory (nothing created) and exit 1 for options
  out of range, for both commands, before any network request; `bootstrap-worker-state` without a
  key, with a short one, on a clone that isn't clean, or with a bad prefix (exit 1), and on a clean
  clone with the log unreachable (exit 2), writing nothing; and a whole `bootstrap-worker-state`
  against the offline test log served on loopback: the objects open under the key for their
  names, the key from a file (with its newline) and from the environment give identical objects,
  an ignored stray file and an oversize key file are refused.
- `tests/audit.rs`: the rolling audit: a cycle in one-bundle steps reads every bundle once and
  ends at the state of a scan from leaf 0; the seal-record and tile-fetch bounds cut steps short
  and every step still progresses; the target stays pinned while the saved state moves on; a
  rewritten state (a counted seal dropped) is `AuditMismatch`, also after the state moved on; a
  fork against the target or the audit's own progress and an alarm below the target are safety
  stops; progress of another verifier restarts the cycle, a state of another verifier waits;
  `AuditState`'s strict encoding; `check_mirror_with_state` gives the saved state at the head.
  `src/worker_state.rs`'s unit tests: a tag verifies only for its key, object name and bytes;
  short keys refused; `MirrorTip`'s strict encoding.
- `tests/e2e.rs` (ignored; `crates/rpl-log-worker/scripts/e2e.sh` runs it): the CLI seals a
  `wrangler dev` sequencer with TEST-ONLY authorities served by the test on loopback, the mirror
  re-verifies, and a second run is a no-op; then, with the Worker's TEST-ONLY hook, a seal is lost
  on the idle log and one `seal-once` recovers with a nudge; then a deleted head copy fails
  `check-mirror` (exit 5) and is repaired by an idle run; then a foreign head copy (one byte
  changed) is exit 4 for both commands and is left in place; then `seal-once --state`: a first run
  saves the state, a second resumes from it and seals only the new entries, a state of another log
  is discarded for a full scan, and a tampered saved root is exit 4 (the file left as it was). Its
  two failover phases run around the script's restart of the Worker with the genesis's standby log
  key (SPEC D61): a seal under key A, then, under key B, both keys' checkpoints and receipts
  verify, a seal is mirrored on top of A's, and the scan from genesis counts both eras' seals with
  no alarm. Two more phases follow the Worker README's failover runbook: with A's older checkpoint
  put back into the local bucket (a crash in the first round under B, simulated), the sequencer
  refuses to load and every `add-entry` is `503`; after the runbook's recovery (`rpl-ops
  resign-checkpoint` with B, put back), the log carries on under B and a seal is mirrored on top
  of the earlier ones with no alarm.

# Adversarial Review: `rpl-publisher` 0.1.0 (`rust/publisher`, head `5397914`)

Reviewed `git diff origin/main...HEAD` by reading (`cargo` is unavailable in this sandbox) against SPEC v0.3.5 (§7.1–§7.3, §7.5, §7.8, §21, D49, D53–D59) and the sibling crates (`rpl-tlog`, `rpl-tsa`, `rpl-log-worker`).

## Verdict: Request changes

The core protocol flow in `seal_once`, the skip rule, token verification/budgeting, secret transport/redaction, and wasm32/TEST-ONLY isolation are well-structured and sound. However, there are six **major** defects in `DirMirror` (non-atomic CAS under concurrency, unrecovered stale `<dir>/checkpoint` on idle runs, and temp-file leak/PID-reuse wedging) and in the `check-mirror` CLI (a panic on `tile_concurrency = 0`, filesystem mutation with silent exit 0 on a nonexistent mirror directory, and silent exit 0 on a corrupt/missing/forged/forked `<dir>/checkpoint`), plus minor gaps in `post_seal` error handling, operational diagnostics, docs, and test coverage.

---

## Findings

### Major

#### M1. `DirMirror::publish` is not atomic under concurrency: overlapping writers can break CAS, regress `<dir>/checkpoint`, or mirror a fork
- **Where:** `crates/rpl-publisher/src/dir_mirror.rs:242-266` (vs. contract in `crates/rpl-publisher/src/mirror.rs:7-16`)
- **Failure scenario:** `publish_sync` performs `largest()` → `check_update()` → `create_entry()` → `write_head()` with no mutual exclusion.
  1. **Head regression:** Suppose the mirror is at size 5 and two overlapping runs (e.g., a slow run overlapped by the next `P_seal` tick or a host retry) both read `head = 5`. Run B publishes size 12 (`checkpoints/000...012` and `checkpoint` = 12). Run A then links `checkpoints/000...010` (`hard_link` succeeds because size 10 does not exist) and calls `write_head`, **overwriting `<dir>/checkpoint` back to size 10**.
  2. **Mirrored fork:** If the log forked after size 5 and Run A holds size 10 (branch A) while Run B holds size 12 (branch B), both pass `check_update(Some(5), ...)` concurrently and both `hard_link` calls succeed, leaving conflicting branches in `checkpoints/`.
  `dir_mirror.rs:29-31` disclaims concurrent runs, contradicting `mirror.rs:7-11`'s contract that `Mirror::publish` is an atomic compare-and-swap refusing concurrent writers.
- **Fix:** Serialize `publish_sync` (and head repair, M2) with an exclusive OS advisory lock (`flock`) on `<dir>` or `<dir>/.lock` (outside `checkpoints/`), re-reading `largest()` *after* acquiring the lock. Because the workspace sets `unsafe_code = "forbid"` and MSRV is 1.88 (`std::fs::File::lock` stabilized in 1.89), either use a small safe locking crate (e.g. `fs4`) under the `native` feature or bump MSRV to 1.89.

#### M2. A crash between `create_entry` and `write_head` leaves `<dir>/checkpoint` missing or stale indefinitely on an idle log
- **Where:** `crates/rpl-publisher/src/dir_mirror.rs:175-185, 252-265`, `crates/rpl-publisher/src/seal.rs:174-215`
- **Failure scenario:** Run 1 links `checkpoints/00000000000000000006` (covering a counted seal at index 5) and crashes before `write_head` creates/updates `<dir>/checkpoint`. On Run 2, if no new non-seal entries arrived, `DirMirror::head()` returns `largest()` (size 6); `seal_once` sees `head.size (6) > c.leaf_index (5)`, skips step 4 (catch-up), sees no unsealed entries in step 5, and returns `SealOutcome::Idle` (exit 0) without calling `mirror.publish`. External readers (verifiers, Git/R2 consumers) that read `<dir>/checkpoint` continue to see 404 (on the first seal) or the previous seal's checkpoint indefinitely until new entries arrive and trigger another seal, risking O9a / §7.3 liveness alarms while both `seal-once` and `check-mirror` exit 0. (Future two-object mirrors such as R2 will share this exact two-step crash window.)
- **Fix:** Keep `largest()` authoritative for safety (never let `head()` fall back to a smaller `head_copy()`, which would weaken extension checks against `checkpoints/`), and add a head-sync step (e.g., an optional `Mirror::sync_head` method with a default no-op, or a `DirMirror::repair_head` called by `seal-once`): once `seal_once` has read and verified `mirror.head()` under `log.policy()`, sync `<dir>/checkpoint` if it is missing or differs from the verified largest entry (under the M1 lock). Test crash-before-`write_head` followed by an idle `seal_once`.

#### M3. `check-mirror` silently exits 0 on an unreadable, missing, corrupt-signature, or forked `<dir>/checkpoint`
- **Where:** `crates/rpl-publisher/src/bin/rpl-publisher.rs:270-280`
- **Failure scenario:** After `check_mirror` verifies `checkpoints/`, the CLI checks the published head copy `<dir>/checkpoint` with:
  ```rust
  if let Ok(Some(copy)) = mirror.head_copy()
      && r.mirrored.last().is_some_and(|h| {
          rpl_publisher::mirror::note_checkpoint(&copy).as_ref() != Some(h)
      })
  {
      println!("note: the head copy is stale ...");
  }
  ExitCode::SUCCESS
  ```
  - If `<dir>/checkpoint` is unreadable, > 1 MiB, or corrupt (`Err(_)`), it is silently swallowed and the CLI prints `mirror ok` and exits **0**.
  - If `<dir>/checkpoint` is missing (`Ok(None)`) while `checkpoints/` is non-empty, it exits **0** with no warning.
  - If `<dir>/checkpoint` has matching checkpoint text but a **corrupted or stripped signature**, `note_checkpoint(&copy)` (which does not verify signatures) still equals `Some(h)`, so the CLI exits **0** (`mirror ok`).
  - If `<dir>/checkpoint` contains garbage bytes or a **forked checkpoint**, the CLI merely prints `"note: the head copy is stale"` and still exits **0**.
- **Fix:** Match `mirror.head_copy()` exhaustively:
  - `Err(e)` → exit 5 (or 4 on `DirMirrorError::Corrupt`).
  - `Ok(None)` when `!r.mirrored.is_empty()` → fail non-zero (missing head file).
  - `Ok(Some(copy))` when `!r.mirrored.is_empty()` → open `copy` with `log.policy().open(&copy)` (verifying the log signature) and check that `copy` is byte-identical to `mirror.head()`. If signature verification fails or `copy` is not byte-identical to any verified entry in `mirror.history()`, fail with exit code 4 (`Safety`); if it is byte-identical to an *earlier* verified entry (genuinely stale after an interrupted publish), report it clearly and exit non-zero (or exit 5) rather than reporting a clean `mirror ok`.

#### M4. `check-mirror` mutates the filesystem and exits 0 on a nonexistent `mirror_dir`
- **Where:** `crates/rpl-publisher/src/bin/rpl-publisher.rs:131`, `crates/rpl-publisher/src/dir_mirror.rs:100-105` (contradicts `crates/rpl-publisher/README.md:61`)
- **Failure scenario:** `load()` calls `DirMirror::open(...)` for both `seal-once` and `check-mirror`, and `DirMirror::open` calls `fs::create_dir_all(<mirror_dir>/checkpoints)`. If an operator runs `rpl-publisher check-mirror --config publisher.toml` with a typo in `mirror_dir` or an unmounted volume, `check-mirror` creates `<mirror_dir>/checkpoints`, finds 0 mirrored checkpoints, scans the log, prints `mirror ok: 0 checkpoint(s), head size -, ...`, and exits **0**. In addition, a permission failure in `DirMirror::open` inside `load()` currently exits **1** (`configuration`) instead of **5** (`Mirror`, per `README.md:72`).
- **Fix:** Add `DirMirror::open_existing(dir)` (verifying `dir` and `dir/checkpoints` exist and are directories without creating anything) and use it for `check-mirror`. Return exit code 5 (`ErrorClass::Mirror`) on mirror open failures.

#### M5. `check-mirror` skips `Options` validation, panicking on `tile_concurrency = 0`
- **Where:** `crates/rpl-publisher/src/bin/rpl-publisher.rs:130, 259`, `crates/rpl-publisher/src/seal.rs:336-343`, `crates/rpl-publisher/src/log.rs:144`
- **Failure scenario:** `Options::check()` is only called inside `PublisherConfig::new()`, which `seal-once` calls but `check-mirror` does not. Setting `tile_concurrency = 0` in `publisher.toml` (or passing `Options { tile_concurrency: 0, .. }` directly to the public library function `check_mirror`) reaches `missing.chunks(self.options.tile_concurrency)` at `log.rs:144` and **panics** (`chunk size must be non-zero`). Similarly, `http_timeout_ms = 0` or invalid `max_entry_size` bypasses validation in `check-mirror`.
- **Fix:** Make `Options::check(&self) -> Result<(), ConfigError>` public, call it in `load()` so both CLI subcommands exit 1 on out-of-range options, and defensively guard `self.options.tile_concurrency.max(1)` in `LogClient::fetch_tiles` (or validate `options` in `check_mirror`) so the library API cannot panic.

#### M6. `DirMirror::temp_file` leaks partial temp files on I/O errors and can permanently wedge under PID reuse
- **Where:** `crates/rpl-publisher/src/dir_mirror.rs:188-201`
- **Failure scenario:**
  1. If `f.write_all(bytes)` or `f.sync_all()` fails (e.g., disk full), `temp_file` returns `Err` without deleting `.rpl-publisher-tmp-<pid>-<n>`, leaving a partial file in `<dir>` (which a Git or bucket sync sitting on `<dir>` may pick up).
  2. If the process is killed (`SIGKILL`/power loss) between `create_new(true)` and `remove_file`/`rename`, `.rpl-publisher-tmp-<pid>-0` stays in `<dir>`. In containerized cron/CI hosts where each run frequently executes with the same PID (e.g., PID 1 on a mounted volume), every future run tries `create_new(true)` on `.rpl-publisher-tmp-1-0`, fails with `AlreadyExists` (exit code 5), and **wedges permanently** until manual intervention.
- **Fix:** Remove `path` on `write_all`/`sync_all` failure (e.g., via a drop guard disarmed on success), and include random bytes from `getrandom` (already a direct dependency) in the temp filename so PID reuse cannot collide with a crashed run's leftover file. Under the M1 lock, optionally clean up stale `.rpl-publisher-tmp-*` files before publishing.

---

### Minor

#### m1. `LogClient::post_seal` omits the response body cap check and classifies `5xx`/`429` as `Refused` (exit 3)
- **Where:** `crates/rpl-publisher/src/log.rs:253-303`
- **Failure scenario:**
  1. Unlike `LogClient::get` (`log.rs:106-111`) and `fetch_one` (`tokens.rs:135-139`), `post_seal` does not check `resp.body.len() > MAX_RECEIPT_WIRE_LEN` after `http.post(...)`. Against a custom `Http` implementation that violates the cap contract, an oversized non-200 body flows unbounded into `message(&resp.body)` (`String::from_utf8_lossy`).
  2. A transient edge/proxy `500`, `502`, `504`, or `429` from `POST /seal` returns `PublishError::SealRefused` (`ErrorClass::Refused`, exit code 3) instead of `PublishError::LogStatus` (`ErrorClass::Transient`, exit code 2), inconsistent with `503` without `rpl-leaf-index`.
- **Fix:** Add the `resp.body.len() > MAX_RECEIPT_WIRE_LEN` guard in `post_seal`, and map `429` and `500..=599` (except `503` with `rpl-leaf-index`) to `PublishError::LogStatus` (exit 2), while keeping `4xx` refusals (`400`, `401`, `403`, `404`, `409`, `413`, `422`, etc.) as `SealRefused` (exit 3) — still never retrying `POST /seal` within the same run.

#### m2. CLI `fail()` discards per-authority failure reasons on `TokenError::Insufficient`
- **Where:** `crates/rpl-publisher/src/bin/rpl-publisher.rs:198-201`, `crates/rpl-publisher/src/tokens.rs:75-84`
- **Failure scenario:** When a run fails because fewer than `P_k_tsa` authorities produced valid tokens (e.g., an authority rotated its certificate without a new pin), `fail()` prints only `error (Transient): tokens: 2 of the 3 authorities required gave a valid token` and omits `failures`. Operators cannot see which authorities failed or why.
- **Fix:** In `fail()`, match `PublishError::Tokens(TokenError::Insufficient { failures, .. })` and print each `(name, why)` to `stderr`, matching `report()` at `bin/rpl-publisher.rs:187-189`.

#### m3. Misleading docs on when the mirror is written during an erroring run
- **Where:** `crates/rpl-publisher/src/error.rs:42-43`, `crates/rpl-publisher/README.md:71`
- **Failure scenario:** `error.rs:43` states `"the mirror is written only as a run's last step, after every check"` and `README.md:71` states for exit code 4 `"nothing was mirrored"`. In reality, step 4 (catch-up mirroring, `seal.rs:194`) writes `S` to the mirror before steps 6–8; if step 6, 7, or 8 subsequently fails (including a `Safety` alarm on `M`), `S` *was* mirrored during that run (safely, since `S` passed all checks prior to step 4, and nothing is mirrored after the error).
- **Fix:** Update `error.rs:42-43` and `README.md:71` to state that nothing is mirrored *after* an error (step 4 may already have mirrored a verified catch-up checkpoint `S` before a step 6–8 failure on `M`).

#### m4. Missing test coverage on critical error, polling, and native HTTP paths
- **Where:** `crates/rpl-publisher/tests/offline.rs`, `crates/rpl-publisher/tests/dir_mirror.rs`, `crates/rpl-publisher/src/native.rs`
- **Gaps:**
  - Zero tests for `POST /seal` returning `503` with `rpl-leaf-index` → `GET /receipt/<index>` polling (`log.rs:288-296, 315-337`), `503` without `rpl-leaf-index`, malformed `rpl-leaf-index`, or `rpl-leaf-index` disagreeing with the receipt's index.
  - Zero tests for `verify_sealed` rejecting `RecordMismatch` (wrong hash, non-seal entry, wrong checkpoint/tokens), `BadReceipt` (`index < s_cp.size` or bad receipt signature), `ScanAlarms` (e.g., duplicate/malformed kind-3 record in the log), or `Tiles` (corrupt tile/bundle).
  - Zero tests for combined catch-up + new seal in one run (`SealOutcome::Sealed { caught_up: Some(..), .. }`), a non-seal entry arriving between `size(S)` and `leaf_index(C)` (verifying the skip rule's `floor = C.checkpoint.size` catches it), an empty log (`size == 0`), or `Entropy::fill` failing.
  - Zero negative tests for `check_mirror` (`MirroredWithoutSeal`, out-of-order history, head != largest, forked history entry, scan alarm, corrupt/stale `<dir>/checkpoint`).
  - Zero tests for `ReqwestHttp` (`native.rs`): redirect refusal (`302` must not forward `Authorization`), response size cap enforcement (`Content-Length` and chunked streaming), and request timeout.
- **Fix:** Add offline unit/integration tests for each of the above, plus loopback TCP tests in `tests/` (gated on `native`) for `ReqwestHttp` redirect/cap/timeout behavior.

---

### Nits

- **Dead error variant / always-`None` field:** `PublishError::Entropy(String)` (`crates/rpl-publisher/src/error.rs:68`) is never constructed (`fetch_one` maps entropy failures to `AuthorityFailure::Entropy` → `TokenError::Insufficient`), and `PublishError::RecordNotCounted::verdict` (`error.rs:144`, `seal.rs:311`) is always `None`. Remove or populate them.
- **Loose URL authority tail validation:** `check_url` (`crates/rpl-publisher/src/config.rs:103-112`) accepts malformed authority tails such as `http://[::1]garbage` or `http://localhost:notaport` (safe — cannot send `SEAL_TOKEN` off-loopback, as `reqwest` rejects them — but surfaces as `HttpError::Transport` instead of `ConfigError::Url`). Validate port digits and require `]` to end the host or be followed by `:<port>`.
- **Zeroizing `SecretToken`:** `SecretToken` (`crates/rpl-publisher/src/config.rs:196`) does not zeroize its buffer on drop (unlike `rpl-log-worker`'s `Zeroizing`). Worth adding `zeroize` if the core will run inside a long-lived Worker isolate.
- **Comment accuracy:** `crates/rpl-publisher/src/dir_mirror.rs:255` attributes changing checkpoint signature bytes to `"Azul's grease lines"`, whereas `rpl-log-worker` uses hedged composite signing (as `tests/dir_mirror.rs:198` accurately says).
- **Potential e2e flake:** `crates/rpl-publisher/tests/e2e.rs:254-267` accepts `503` from `POST /add-entry` (pending receipt) and immediately invokes `seal-once` and asserts `last.checkpoint.size > entry_index`; if the checkpoint hasn't published `entry_index` yet when `seal-once` reads `GET /checkpoint`, that assertion could flake.

---

## Recommendation on Item 4 (Known Liveness Gap: Lost Seal After Floor Move on an Idle Log)

### Diagnosis
The concern is **exact and real**:
1. `rpl-log-worker` persists `rpl_seal_floor = size(S)` in Durable Object storage *before* submitting the seal record to Azul's in-memory pool (`crates/rpl-log-worker/src/seal.rs:382-410`). If the isolate restarts or the sequencing round fails before the record is sequenced, the record is lost while `floor` remains at `size(S)`.
2. Every entry in `[last_counted_seal, floor)` (0-indexed) already has a signed receipt with `merge_deadline = sequenced_at + P_mmd`.
3. If the log is then idle, `GET /checkpoint` remains at `size == floor`. Every `seal-once` sees unsealed non-seal entries in `[last_counted_seal, floor)`, wastes TSA quota fetching fresh tokens for `S`, and gets `409` (`size <= floor`). Once `now > merge_deadline + P_clock_skew`, relying parties raise local O9a alarms (and §7.3's mirror-liveness alarm fires after `P_seal + P_mmd`); worse, the next seal taken after traffic resumes turns the honest crash into a **permanent, third-party-verifiable O9a censorship proof**.

### Why Option B (sequencer accepts `size(S) == floor` when no record at that size counts) is UNSAFE
- **Stale R2 checkpoint vs. committed DO state:** `crates/rpl-log-worker/src/seal.rs:226-241` reads `current_head` from the public R2 bucket (`checkpoint`), not from Azul's internal DO state. If the prior seal record *was* sequenced in Azul's DO (advancing the true tree to `floor + 1`) but the R2 `checkpoint` object has not yet been updated or is read slightly stale, `head.size == floor` looks identical to a lost seal. Accepting a second `/seal` at `size(S) == floor` then appends a **duplicate seal record for `floor`** — producing a permanent, self-verifying `SealAlarm::DuplicateSize` proof of operator misbehaviour (D59).
- **Token-shortfall / scan cost:** Even at `head.size > floor`, scanning for an existing record from inside the Sequencer DO adds unbounded work/complexity (and a structurally valid record that temporarily fails token verification under a stricter verifier would still raise `DuplicateSize` for verifiers that accepted it).
- Keeping the sequencer's floor rule **strictly monotonic with zero exceptions** (`size(S) > floor`, floor written before append) is the simplest and strongest defense against self-inflicted misbehaviour alarms and should not be weakened.

### Recommended Fix: Operator-authenticated conditional nudge (`POST /seal/nudge`), not `SUBMIT_TOKEN`
Keep the sequencer's strict `size(S) > floor` invariant completely intact, and advance the tree by one tiny canonical entry **only when stuck at the floor**:

1. **Sequencer (`rpl-log-worker`):**
   - Distinguish the two `409` reasons on `POST /seal` in a machine-readable way (e.g., an `rpl-seal-floor: <floor>` response header when refused for `size(S) <= floor`, vs. no such header when refused by `SealGate` for an in-flight/pooled seal).
   - Add an operator-only endpoint **`POST /seal/nudge`** authenticated by **`SEAL_TOKEN`** (preserving credential separation from `SUBMIT_TOKEN`, unlike naive Option A).
   - Inside the Sequencer DO, under `SealGate::try_enter()`:
     - Check `current_head.size <= floor` (refuse with `409` if `head.size > floor` so it can never spam an active log).
     - Append one tiny, canonical, **non-reserved** entry (e.g., `rpl-seal-nudge/v1\n<floor>\n`, which does not begin with `rpl-seal-record/` and is specified in the §9 record schema for replayers to ignore).
   - **Fail-safety under the R2 lag race:** Even in the exact stale-R2 race that breaks Option B (where the prior seal record *was* already sequenced at index `floor`), `POST /seal/nudge` merely appends a harmless ~30-byte entry at `floor + 1`. It **cannot** create `DuplicateSize` or `NonIncreasing`.
2. **Publisher (`rpl-publisher`):**
   - When `POST /seal` returns `409` with `rpl-seal-floor: <f>` (with `s_cp.size <= f`), re-read `GET /checkpoint`. If the log has already grown past `f`, no nudge is needed.
   - If the log is still at `size <= f`, call `POST /seal/nudge` **at most once per `seal_once` run** (never in a loop), wait (within `poll_attempts`) for `GET /checkpoint` to advance to `S'` with `size(S') > f` (verified to extend `H` and `S` with a clean scan), fetch tokens for `S'`, and complete the seal in the **same run**.
   - Finishing recovery in the same run matters because SPEC §7.5 only requires `P_seal_max < P_mmd`, not `2 * P_seal_max < P_mmd`: waiting for the next `P_seal` tick could still miss `merge_deadline`.
   - *(Optional secondary optimization: expose `GET /seal/floor` under `SEAL_TOKEN` or check it before fetching tokens when `s_cp.size` matches a stuck floor, avoiding one wasted round of TSA requests on the recovery tick.)*

If changing `rpl-log-worker` is temporarily deferred, Option A (publisher appends a heartbeat via `POST /add-entry` with `SUBMIT_TOKEN`, bounded to at most once per run when stuck at `floor`) is **safe** with respect to `DuplicateSize`, but strictly inferior because it mixes `SUBMIT_TOKEN` into the publisher, cannot atomically gate on `SealGate` + `head.size <= floor`, and relies on fragile error-text matching unless `rpl-log-worker` distinguishes floor `409`s from busy `409`s.

---

## Checked and Sound

- **Every `seal_once` path to `Mirror::publish`:**
  - Step 4 (catch-up, `seal.rs:194`) only publishes `S` after opening `H` and `S` under the genesis policy, proving `S` extends `H` from tiles authenticated against `S`'s root, running a full contiguous `SealScanner` scan of `S` from leaf 0 (verified against the genesis pin) with zero alarms, and verifying `latest` is a counted seal record with `head.size <= c.leaf_index < s_cp.size`.
  - Step 8 (`seal.rs:249`) only publishes `M` after proving `M` extends both `H` and `S`, running a full contiguous `SealScanner` scan of `M` from leaf 0 with zero alarms, verifying `record_hash(entry) == receipt.entry_hash()`, verifying the entry parses as a `SealRecord` matching exact `S` and sent token hashes, and verifying `scan_m.counted()` contains the record at `receipt.leaf_index()`.
  - `verify_sealed` (`seal.rs:274, 277`) properly accounts for step 4 having updated `head = Some(s)`.
- **Skip rule (`seal.rs:200-205`):** Using `floor = latest.map_or(0, |c| c.checkpoint.size)` over `floor..s_cp.size` with `!is_reserved_entry(e)` handles all cases accurately: empty log (`size == 0`) is `Idle`; genesis-only (`size == 1`) seals; seal records alone do not trigger re-sealing forever; non-seal entries landing between `size(S)` and `leaf_index(C)` are caught on the next run; user entries cannot be starved because `POST /add-entry` refuses `rpl-seal-record/`.
- **Token fetching & size budget (`tokens.rs`, `config.rs`, `native.rs`):** Fresh 16-byte random nonce per authority request via `Entropy` (`getrandom`), bound in `TimeStampRequest` (`certReq = true`) and checked via `verify_token(..., core::slice::from_ref(pinned), Some(&nonce))` strictly against that single authority's genesis pins; authorities validated against `P_tsa_list` (no unknowns, no duplicates, `>= P_k_tsa`) and normalized to genesis order; `ReqwestHttp` disables redirects (`Policy::none()`), disables compression features, and enforces both `Content-Length` and streaming chunk caps; `fit_budget` uses exact `SealRequest::record_len` for `longest_key_algorithm()`, drops the largest token (later in genesis order on tie via `max_by_key`), preserves genesis order of kept tokens, and never drops below `P_k_tsa`.
- **Secrets (`config.rs`, `log.rs`, `native.rs`, `bin/rpl-publisher.rs`):** `LogConfig::new` restricts plain `http://` strictly to `localhost`, `127.0.0.1`, and `[::1]` while banning `@`, `?`, `#`, whitespace, control bytes, and non-ASCII (no URL parser confusion can leak `SEAL_TOKEN` off-loopback); `SEAL_TOKEN` is read only from the environment, validated as visible ASCII, redacted in `Debug` with no `Display`, marked `set_sensitive(true)` in `reqwest`, sent only on `POST /seal` (never to TSAs or GETs), and never included in errors or logs; `reqwest` transport errors strip the URL via `without_url()`.
- **TEST-ONLY isolation & wasm32 build (`Cargo.toml`, `src/`):** All TEST-ONLY fixture dependencies (`p384`, `x509-cert`, `der`, `rand`, `sha2`) live strictly in `[dev-dependencies]`; `#[path = ".../rpl-tlog/tests/common/tsa.rs"]` appears only in `tests/common/mod.rs` and `tests/e2e.rs`; `default = []` keeps `reqwest`/`tokio`/`serde`/`toml`/`dir_mirror`/`native` and all `std::fs`/`std::time`/`std::process` usage gated behind `feature = "native"`, with `getrandom` `wasm_js` configured for `wasm32-unknown-unknown`.
- **README example authority URLs (`README.md:106-125`):** All six listed authorities (`digicert`, `sectigo`, `globalsign`, `microsoft`, `certum`, `identrust`) are D51-compliant and distinct organisations under D55 (QuoVadis and Entrust are properly omitted).

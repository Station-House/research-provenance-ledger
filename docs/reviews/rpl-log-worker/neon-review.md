# Review: the RPL sequencer (`worker/sequencer`)

**Verdict: Request changes** (1 blocker, 3 majors, 8 minors).

The implementation is clean, well-structured, and closely matches Azul's `generic_log_worker` internals and `rpl-tlog` 0.3.x. Offline verification passed cleanly with `cargo --config review/vendor-config.toml`:
- `cargo fmt --all --check` — pass
- `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` — pass (0 warnings)
- `cargo test --workspace --all-features --offline` — pass (all unit/integration/doc tests green; e2e ignored)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline` — pass
- `cargo build --target wasm32-unknown-unknown -p rpl-tlog -p rpl-sig -p rpl-log-worker --offline` — pass
- `cargo clippy --target wasm32-unknown-unknown -p rpl-log-worker --offline -- -D warnings` — pass

No public-repo hygiene violations were found across the branch diff (no local paths, private names, Cloudflare account IDs, routes, or committed secrets).

---

## Blockers

### B1. Non-atomic R2 upload and incomplete idempotency verification in `write_receipt_batch` allow batch-object overwrite and receipt equivocation
- **Location:** `crates/rpl-log-worker/src/sequencer_do.rs:173-205` (calling `ObjectBucket::upload` at `review/vendor/generic_log_worker/src/lib.rs:796-800`)
- **Problem:**
  1. **Unconditional `PUT` overwrite / equivocation race:** `write_receipt_batch` does a non-atomic `objects.fetch(&key)` (`:173`), signs a fresh `ReceiptBatch` (`:193`), and uploads it with `ObjectBucket::upload` (`:195`), which executes an unconditional R2 `put` without `onlyIf: { etagDoesNotMatch: "*" }`. Within a single isolate `alarm_mux` serializes alarms, but if the Sequencer DO is evicted or times out while the R2 `PUT` is still in flight, the restarted isolate runs `retry_checkpoint_callback`, calls `fetch(&key)` before the first `PUT` lands, gets `None`, signs a **second** batch, and overwrites the first object. If `p_mmd_millis` changed in the deployment that triggered the eviction, two different signed `ReceiptBatch` statements (distinct `merge_deadline`s) are issued for the same `[old_size, new_size)` range—an equivocation on receipts. Even with unchanged `p_mmd_millis`, hedged signing produces different bytes/signatures and overwrites an `immutable`-cached public object.
  2. **Unchecked signature and `sequenced_at` on `existing`:** In the `if let Some(existing)` branch (`:178-190`), `BatchObject::from_bytes` checks syntax, `count`, and `batch_root`, but does **not** verify the kind-2 composite signature on `existing.note`, nor does `same` check `existing.batch.sequenced_at == batch.sequenced_at`. On a retry, `PendingCheckpointCallback.new_time` is persisted in DO storage and never changes (only `merge_deadline` could change if `p_mmd_millis` was reconfigured between attempts). Accepting an unsigned/wrong-key/wrong-timestamp object would delete `PENDING_CHECKPOINT_CALLBACK_KEY` and leave an invalid batch permanently published.
- **Fix:**
  1. Upload the batch object directly through `bucket.put(&key, object.to_bytes())` with `http_metadata(...)` and `.only_if(worker::r2::Conditional { etag_does_not_match: Some("*".into()), ..Default::default() })` (supported in `worker` 0.8.5 at `r2/builder.rs:72-82,226-243`). If `.execute().await?` returns `Ok(None)` (another attempt committed the key first), re-fetch `&key` and run the `existing` verification helper instead of overwriting.
  2. Extract an `existing_matches` helper that also checks `existing.batch.sequenced_at == batch.sequenced_at` and verifies `existing.note` with `ReceiptBatch::open(&existing.note, &WitnessPolicy::from_genesis(&crate::GENESIS)...)` (or `signer.verifier(SignatureKind::ReceiptBatch)`).

---

## Majors

### M1. `POST /add-entry` returns `503` with `rpl-leaf-index` on a batch/entry integrity mismatch, directing clients to fetch another entry's receipt
- **Location:** `crates/rpl-log-worker/src/frontend.rs:289-297`
- **Problem:** When `read_batch(&bucket, metadata.old_tree_size)` succeeds (the batch object already exists in R2) but `batch.receipt(metadata.leaf_index, Some(&pending.data))` returns `None`, the metadata (from KV or sequencer) disagrees with the immutable batch object (index out of range or `record_hash(&pending.data) != leaf_hashes[offset]`). Returning `receipt_pending(metadata.leaf_index)` (`503` + `rpl-leaf-index` + `Retry-After: 1`) tells the client the receipt is merely pending and instructs it to retry `GET /receipt/<index>`. Because `GET /receipt/<index>` does not check the submitted entry bytes, it will return `200` with the receipt for whatever **other** entry lives at `metadata.leaf_index` (an honest client checking `receipt.entry_hash()` will reject it and loop; a careless caller could accept the wrong entry's receipt).
- **Fix:** Return `internal(...)` (`500 Internal Server Error`, without `rpl-leaf-index` or `Retry-After`) on a `None` result from `batch.receipt` when the batch object already exists.

### M2. Idle-round PQ checkpoint signing runs every `sequence_interval_millis`, contradicting docs and burning continuous CPU/R2/DO quota
- **Location:** `crates/rpl-log-worker/config.dev.json:6-7`, `crates/rpl-log-worker/src/config.rs:30-37`, `crates/rpl-log-worker/README.md:144-145,157-159,209-211` (interacting with `review/vendor/generic_log_worker/src/log_ops.rs:246-252`)
- **Problem:** In Azul's `PoolState::take` (`log_ops.rs:246-252`), `else if self.sequence_skips >= max_sequence_skips` is `0 >= 0` (always true when `max_sequence_skips == 0`), so it returns `Some(vec![])` on **every** alarm even when the pool is empty ("even if there are no entries, we want to create a new checkpoint"). Consequently, every `sequence_interval_millis` (1 s in dev), an idle sequencer:
  - computes a full code-1 composite signature (ML-DSA-87 + SLH-DSA-SHA2-128s, ~0.3 s wasm CPU) over an unchanged `(origin, size, root)` checkpoint (RPL checkpoints have no timestamp: `REQUIRE_CHECKPOINT_TIMESTAMP = false`),
  - writes `STAGING_KEY`, CAS-updates `CHECKPOINT_KEY` and `PENDING_CHECKPOINT_CALLBACK_KEY` in DO storage,
  - uploads `checkpoint` to R2, runs the callback (no-op on `new_size <= old_size`), and deletes `PENDING_CHECKPOINT_CALLBACK_KEY`.
  Even with `max_sequence_skips > 0`, Azul still signs an empty checkpoint every `max_sequence_skips + 1` alarms. Both `config.rs:31` ("Each non-empty round produces one checkpoint and one receipt batch") and `README.md:210` misstate this behavior. In addition, per SPEC v0.3.3 D53, the Worker's sequencing interval is now `P_batch` (distinct from the external operator `P_seal` cadence), while `config.rs:5-7,30-34` and `README.md:157-159` still describe the `P_seal` mapping as an open spec item.
- **Fix:**
  1. Update `config.rs` and `README.md` to reflect D53 (`sequence_interval_millis` = `P_batch`; `P_seal` is the external seal/attestation/mirror cadence) and accurately document Azul's idle-checkpoint signing behavior.
  2. Before deploying to real Workers, avoid continuous idle SLH-DSA signing by either adding a `sequence_on_idle: bool` / `skip_empty_rounds` option upstream in Azul's `SequencerConfig` (preferred for logs with `REQUIRE_CHECKPOINT_TIMESTAMP = false`) or documenting/enforcing a production `max_sequence_skips` and `P_batch` floor sized for the Workers CPU budget.

### M3. `GET /receipt/<index>` lookup has zero test coverage on `start_after`/pagination, silently ignores truncated-list errors, and misclassifies permanently missing non-tail batches
- **Location:** `crates/rpl-log-worker/src/frontend.rs:315-373`
- **Problem:**
  1. **Untested `start_after` (`index >= 2500`) and multi-page pagination:** The math in `lookup_window_start` (`index.saturating_sub(2499)`) and `start_after(batch_key(start - 1))` is right, and switching from `start_after` to `cursor` on page 2+ is right, but `find_batch_start` is coupled directly to `worker::Bucket` and neither unit tests nor `tests/e2e.rs` exercise `start_after` or pagination.
  2. **Silent premature termination on missing cursor (`frontend.rs:334`):** `cursor = page.cursor().filter(|_| page.truncated())` silently exits the loop with an earlier `found` if `page.truncated()` is `true` without a cursor (contrast Azul's `cleaner_do.rs:282-285`, which errors).
  3. **Permanently missing middle batch returns silent `503` (`frontend.rs:358-372`):** Because `retry_checkpoint_callback` blocks later rounds while an earlier callback is pending, if `find_batch_start` encounters a batch key `> index` while the preceding batch does not contain `index`, the batch for `index` is permanently missing from R2 rather than pending. Currently `receipt_for` returns `503` (`Retry-After: 1`) forever with no error log.
- **Fix:**
  1. Extract the scan/pagination logic in `find_batch_start` over a small mockable `ListPage` closure/trait so unit tests cover `index` in `{0, 2499, 2500, 2501, u64::MAX}`, multi-page `cursor` handoff, exact-boundary batches of size `MAX_BATCH_LEN`, and missing-batch scenarios.
  2. Return `Err("truncated R2 listing without cursor".into())` when `page.truncated() && page.cursor().is_none()`.
  3. Have `find_batch_start` report whether a key `> index` was observed; if so and the candidate batch doesn't contain `index`, log `log::error!` and return `500` instead of `503`.

---

## Minors

### m1. `BatchObject::from_bytes` lacks an upfront byte-length cap, and `BatchObject::new` does not enforce `MAX_BATCH_LEN`
- **Location:** `crates/rpl-log-worker/src/batch.rs:102-123,147-173`
- **Problem:** Unlike `ReceiptWire::from_bytes` (`crates/rpl-tlog/src/receipt.rs:640`), `BatchObject::from_bytes` does not cap `bytes.len()` before scanning for `\n` or copying `rest.to_vec()` at line 172 (deferring the 1 MB note limit until `Note::from_bytes` inside `BatchObject::new`). Also `BatchObject::new` does not check `batch.count <= MAX_BATCH_LEN`, so it can construct an object whose `to_bytes()` fails `from_bytes()`.
- **Fix:** Define `MAX_BATCH_OBJECT_LEN` (header bound for `MAX_BATCH_LEN` hashes + `rpl_tlog::receipt::MAX_WIRE_NOTE_LEN`), reject `bytes.len() > MAX_BATCH_OBJECT_LEN` at the top of `BatchObject::from_bytes`, and reject `batch.count > MAX_BATCH_LEN` in `BatchObject::new`.

### m2. Duplicate `BatchTree::new` per receipt lookup and unnecessary batch download/hashing on `404`
- **Location:** `crates/rpl-log-worker/src/batch.rs:111,200`, `crates/rpl-log-worker/src/frontend.rs:356-373`
- **Problem:** `BatchObject::from_bytes` builds `BatchTree::new(&leaf_hashes)` to verify `batch_root`, discards the tree, and `BatchObject::receipt` rebuilds `BatchTree::new(&self.leaf_hashes)` again. Moreover, on unauthenticated `GET /receipt/<unsequenced>` near the tip (e.g. `tree_size`), `receipt_for` lists R2, downloads and parses the full last batch (up to 2500 hashes + Merkle tree), discards it, and only then reads `checkpoint` to return `404`.
- **Fix:** Cache `BatchTree` on `BatchObject` (avoiding the second build), and in `receipt_for` either check `index < tree_size` first or check `batch.contains(index)` before building `BatchTree` for the proof.

### m3. `tiles::leaf_hash_tiles` allocates `O(range.len())` instead of `O(range.len() / 256)`
- **Location:** `crates/rpl-tlog/src/tiles.rs:236-243`
- **Problem:** `leaf_hash_tiles` collects `stored_hash_index(0, i)` for every leaf in `range` (`Vec<u64>` of length `range.end - range.start`). A wide caller-supplied range (e.g., `0..u64::MAX`) will OOM/panic even though the planner only returns tile paths. Right above it, `entry_tiles` (`:215-221`) already avoids this by picking one representative leaf per touched 256-leaf tile.
- **Fix:** Compute one representative index per touched level-0 tile (`(range.start >> TlogTile::HEIGHT)..=((range.end - 1) >> TlogTile::HEIGHT)` → `stored_hash_index(0, n << TlogTile::HEIGHT)`), matching `entry_tiles`.

### m4. Azul's checkpoint grease signature line causes `CosignedCheckpoint::ignored_signers()` to always contain `origin` (undocumented for clients)
- **Location:** `crates/rpl-log-worker/README.md`, `crates/rpl-log-worker/tests/e2e.rs:306` (interacting with `review/vendor/generic_log_worker/src/log_ops.rs:76-80` and `review/vendor/tlog_checkpoint/src/lib.rs:584-620`)
- **Problem:** Azul's `sign_checkpoint` prepends two grease lines to every checkpoint, including one under `origin` with a key ID drawn from 256 fixed hashes `SHA-256("grease\n" || u8)[:4]`. Under `rpl_tlog::WitnessPolicy::open`, that line puts `origin` in `CosignedCheckpoint::ignored_signers()` on every checkpoint; clients or monitors alerting on non-empty `ignored_signers()` will false-alarm. (Separately, if a generated log key's `note_key_id` ever lands in that 256-value set—probability `2^-24`—1 in 256 checkpoints would fail `tlog_checkpoint::open_checkpoint` in `SequenceState::load` and `GenericCleaner` because `Note::verify` stops at the first occurrence of `(name, id)`.)
- **Fix:** Document the expected grease signature lines and non-empty `ignored_signers()` in `crates/rpl-log-worker/README.md`, assert `cosigned.invalid_signers().is_empty()` in `tests/e2e.rs`, and optionally reject those 256 `note_key_id`s in `rpl-ops keygen`/`genesis`.

### m5. Secret zeroization gaps in `rpl-ops` and missing root `.gitignore` entries
- **Location:** `crates/rpl-ops/src/main.rs:174-182,254-259`, `.gitignore:1`
- **Problem:**
  1. `encode_hex` allocates exact capacity `2 * bytes.len()`; `contents.push('\n')` (`main.rs:181`) reallocates the `String`, leaving an unzeroized heap copy of the hex secret key. Likewise in `dev_setup` (`:254-259`), `encode_hex(token.as_ref())` is an unzeroized temporary `String` and `format!` may reallocate intermediate buffers containing `LOG_SIGNING_KEY` and `SUBMIT_TOKEN`.
  2. Only `crates/rpl-log-worker/.gitignore` ignores `.dev.vars` and `.dev/`. Because `rpl-ops dev-setup` defaults to `--dir .`, running `rpl-ops dev-setup --origin ...` from the repo root creates unignored secret files at the root.
- **Fix:** Pre-allocate a `Zeroizing<String>` with full capacity (including `\n` / `.dev.vars` boilerplate) and write hex directly into it; add `.dev.vars`, `.dev.vars.*`, and `.dev/` to the root `.gitignore`.

### m6. Worker secret handling: `Cleaner` loads `LOG_SIGNING_KEY` unnecessarily, and `SUBMIT_TOKEN` is not zeroized
- **Location:** `crates/rpl-log-worker/src/cleaner_do.rs:27-37`, `crates/rpl-log-worker/src/signer.rs:92-102`, `crates/rpl-log-worker/src/frontend.rs:182`
- **Problem:**
  1. `Cleaner` reads `LOG_SIGNING_KEY` and runs full ML-DSA-87 + SLH-DSA key derivation just to obtain a public key already embedded in `GENESIS.log_keys()`, unnecessarily copying the secret into the Cleaner isolate's JS heap and memory.
  2. `frontend.rs:182` reads `SUBMIT_TOKEN` into an unzeroized `Option<String>` (inconsistent with `signer.rs:66`).
- **Fix:** When `GENESIS.log_keys().len() == 1`, use `GENESIS.log_keys()[0]` directly in `Cleaner` without reading `LOG_SIGNING_KEY` (for multi-key rotation, select the active public key via a public config/env `key_id`); wrap `SUBMIT_TOKEN` in `Zeroizing`.

### m7. HTTP surface hardening: multiple `Authorization` headers, `WWW-Authenticate`, `GET /receipt` cache/CORS headers, `/tile` path validation
- **Location:** `crates/rpl-log-worker/src/frontend.rs:96-110,135-147,190,425-429`
- **Problem:**
  1. `headers.get(header::AUTHORIZATION)` inspects only the first header if multiple `Authorization` headers are sent; `401` omits `WWW-Authenticate: Bearer` (RFC 9110 §15.5.2).
  2. `GET /receipt/<index>` reuses `receipt_response` (`Cache-Control: no-store`, no `Access-Control-Allow-Origin: *`), even though a sequenced receipt is an immutable public artifact like `/receipt-batch/...` and `/tile/...` (`POST /add-entry` should remain `no-store`).
  3. `GET /tile/{*path}` forwards arbitrary paths to R2 without basic syntax/length checks (no path-traversal risk since R2 keys are flat, but junk paths still incur R2 reads).
- **Fix:** Reject requests with `headers.get_all(header::AUTHORIZATION).iter().count() != 1`; add `WWW-Authenticate: Bearer` on `401`; set `public, max-age=604800, immutable` and `Access-Control-Allow-Origin: *` on `GET /receipt/<index>` (keeping `no-store` on `POST /add-entry`); validate `/tile/{*path}` syntax/length before querying R2.

### m8. CI workflow hardening and `e2e.sh` / `wrangler.jsonc` ergonomics
- **Location:** `.github/workflows/rust.yml:12-17,44-63`, `crates/rpl-log-worker/scripts/e2e.sh:46,56`, `crates/rpl-log-worker/wrangler.jsonc:19`
- **Problem:**
  1. Actions use mutable version tags (`@v4`, `@stable`, `@v2`) matching the repo's existing workflows, and the workflow does not declare minimal `permissions: contents: read`. Pinning third-party actions (`dtolnay/rust-toolchain`, `Swatinem/rust-cache`) to full commit SHAs is stronger supply-chain hygiene for a public security repo. (Also note `worker-build` 0.8.5 fetches `wasm-bindgen-cli` and `wasm-opt` from GitHub Releases at build time.)
  2. `scripts/e2e.sh:56` calls `curl` without `--max-time` (could hang if a connection stalls), and `:46` runs `wrangler dev` without `--no-live-reload` or `WRANGLER_SEND_METRICS=false` (locally, where `CI=true` is unset).
  3. `wrangler.jsonc:19` runs `cargo install -q --locked worker-build@0.8.5` unconditionally even when already installed by CI.
- **Fix:** Add `permissions: contents: read` and consider SHA-pinning actions in `.github/workflows/rust.yml`; add `--max-time 2` to the `curl` probe and `WRANGLER_SEND_METRICS=false` + `--no-live-reload` in `scripts/e2e.sh`; guard `cargo install` in `wrangler.jsonc:19` with a check for an existing matching `worker-build`.

---

## Verification of key properties (what held up)

1. **Ordering & no receipt without published tree:** Verified against `review/vendor/generic_log_worker/src/log_ops.rs:1165-1221` and `sequencer_do.rs:231-238,341-348`. Azul atomically commits the new checkpoint + `PENDING_CHECKPOINT_CALLBACK_KEY` (`swap_and_put`), uploads all staged data and hash tiles (`apply_staged_uploads`), uploads the checkpoint to R2, and **only then** invokes `checkpoint_callback` before releasing metadata via `sender.send_replace`. On crash before R2 upload completes, `SequenceState::load` replays `apply_staged_uploads` and uploads the checkpoint before `alarm_impl` runs `retry_checkpoint_callback`. `write_receipt_batch` reads hash tiles back from R2 and authenticates them against the checkpoint root (`TileSet::leaf_hashes`) before signing.
2. **Genesis as leaf 0 & startup checks:** Verified against `sequencer_do.rs:350-354` and `log_ops.rs:988-992`. `RplLogEntry::initial_entry()` puts the embedded genesis first on an empty log and `sequence_entries` asserts `entry.lookup_key() == initial_entry.lookup_key()` at `n == 0` (under `panic=abort`, any non-fatal loss of round 1 causes an isolate abort and clean restart from size 0). `build.rs`, `check_config()`, and `LogSigner::new(&GENESIS, key, rng)` enforce origin match and key membership; a Worker rebuilt against a different genesis cannot load an existing checkpoint signed under the old `genesis_pin` because `open_checkpoint` binds the pin.
3. **Composite signing & bindings:** `RplCheckpointSource` emits exactly one kind-1 composite signature under `LogBinding::rpl(origin, pin)` and rejects foreign origins; `ReceiptBatch::sign` uses the same `Rc<RplSigner>` with kind 2.
4. **Wire format strictness (`rpl-receipt/v1`):** `ReceiptWire::from_bytes` enforces `MAX_RECEIPT_WIRE_LEN`, strict decimals (no leading zeros), canonical 44-char padded standard base64 (`BASE64_STANDARD` rejects non-canonical trailing bits), `n <= 64`, single blank separator, and `canonical_note` (`Note::from_bytes` + `ReceiptBatch::from_text` + byte-for-byte `n.to_bytes() == note`). `Receipt::from_wire` delegates directly to `ReceiptWire::from_bytes(bytes)?.open(policy)` → `Receipt::open`, so it cannot accept anything `Receipt::open` rejects.
5. **Bearer auth & body drain:** `authorized` fails closed when `SUBMIT_TOKEN` is unset/empty, runs before reading the body, and compares SHA-256 digests in constant time (`subtle::ConstantTimeEq`), hiding both token content and length. `read_entry` bounds heap buffering at `max_entry_size` and caps the drain at `DRAIN_LIMIT` (1 MiB).
6. **`rpl-ops keygen`:** Uses `OpenOptions::create_new(true)` with Unix mode `0600` (atomic no-overwrite, never world-readable) and never prints secret material.

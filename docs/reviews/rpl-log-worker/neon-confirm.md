# Confirmation: the RPL sequencer (`worker/sequencer`, after fix round 1)

**Verdict: Approve** (0 blockers, 1 minor nit).

All findings from `review/REVIEW.md` (**B1**, **M1–M3**, **m1–m8**) and the `rpl-entry-receipt/v1` rename are cleanly resolved with solid unit-test coverage and no regressions.

Offline verification on `4b51956` (`cargo --config review/vendor-config.toml ... --offline`) passed with zero warnings:
- `cargo fmt --all --check` — pass
- `cargo clippy --workspace --all-targets --offline -- -D warnings` — pass
- `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` — pass
- `cargo test --workspace --all-features --offline` — pass (`rpl-log-worker`: 22 unit tests + 1 ignored e2e; `rpl-ops`: 10; `rpl-sig`: 12 + 20; `rpl-tlog`: all suites green)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline` — pass
- `cargo build --target wasm32-unknown-unknown -p rpl-tlog -p rpl-sig -p rpl-log-worker --offline` — pass
- `cargo clippy --target wasm32-unknown-unknown -p rpl-log-worker --offline -- -D warnings` — pass

---

## Blockers

None.

---

## Confirmation of key items

### B1. Create-only, verified receipt-batch writes (`0213f4e`)
- **R2 conditional put in `worker` 0.8.5:** Verified against `review/vendor/worker/src/r2/builder.rs:72-93,226-277`. `R2Store::put_if_absent` (`crates/rpl-log-worker/src/sequencer_do.rs:158-175`) passes `Conditional { etag_does_not_match: Some("*".into()), ..Default::default() }`, which serializes to `onlyIf: { etagDoesNotMatch: "*" }` (leaving other fields `undefined`)—R2's RFC 7232 `If-None-Match: *` create-only semantic. When an object already exists, R2 leaves it untouched and resolves `null`, which `PutOptionsBuilder::execute` maps to `Ok(None)` → `put_if_absent` returns `Ok(false)`. (Confirming this behavior on production R2 before first deployment remains a sensible pre-deploy check, as noted in `FIX-REPORT.md`.)
- **Completeness of `check_existing` (`crates/rpl-log-worker/src/batch_writer.rs:82-117`):** Parses strictly via `BatchObject::from_bytes` (length cap, canonical header/hashes, canonical signed note, `count <= MAX_BATCH_LEN`, Merkle root matches hashes), cryptographically verifies the kind-2 composite signature under the embedded genesis via `ReceiptBatch::open(&existing.note, policy)`, checks `signed == existing.batch`, and checks all six `ReceiptBatch` fields (`origin`, `first_index`, `count`, `batch_root`, `sequenced_at`, `merge_deadline`) plus `existing.leaf_hashes == leaf_hashes`. Complete.
- **Retry/eviction interleavings:** Under atomic R2 create-only `put_if_absent`, no interleaving of callback redeliveries and DO evictions can publish two different signed batches for one range:
  - Normal redelivery sees the existing object on `store.get(&key)` and verifies it without signing or putting (`Outcome::AlreadyPresent`).
  - If an evicted isolate's in-flight `PUT` races a restarted isolate's `PUT`, R2 commits at most one of them; the loser gets `Ok(false)`, discards its in-memory object, re-fetches the winner, and verifies it via `check_existing` (`Outcome::LostRaceVerified`, or errors and stalls the log if mismatched—never overwriting).
  - Non-empty rounds strictly advance `old_size` via atomic CAS on `CHECKPOINT_KEY` and `retry_checkpoint_callback` blocks subsequent rounds until the callback succeeds, so distinct rounds never share a key.

### M2. Idle-checkpoint signature cache and D53 (`b293ede`)
- **Can a signature ever be reused over different text?** No. `RplCheckpointSource::sign_now` (`crates/rpl-log-worker/src/signer.rs:123-141`) keys its in-memory cache on the exact `text = checkpoint.to_bytes()` bytes passed to `self.signer.sign_line(SignatureKind::Checkpoint, &text)` and placed into `Note::new` by Azul (`log_ops.rs:80`). `self.signer` (key + genesis binding) is immutable for the DO instance, `CheckpointText::to_bytes()` covers all four fields (`origin`, `size`, `hash`, `extension`), and `sign_now` is synchronous with non-overlapping `RefCell` borrows.
- `p_batch_millis` (`P_batch`), D53 batch-vs-seal documentation, Azul idle storage behavior, and the 5 s deployment recommendation are clearly documented in `config.rs` and `README.md`.

### M3. Receipt lookup and tests (`674a1af`)
- `batch::find_batch_start` (`crates/rpl-log-worker/src/batch.rs:107-132`) cleanly separates listing from R2 (`ListFrom`/`ListPage`), errors on `truncated && cursor.is_none()`, and returns `Lookup { candidate, later_exists }`.
- `receipt_for` (`crates/rpl-log-worker/src/frontend.rs:381-413`) short-circuits unsequenced indices (`index >= tree_size`) to `404` before listing or downloading any batch, serves `200` when contained, logs `error!` and returns `500` when `later_exists` is true (permanently missing non-tail batch), and returns `503` otherwise (pending tail batch).
- Unit tests in `batch::tests` (`:418-560`) cover `0`, `2499`, `2500`, `2501`, `index - 2499` boundary, `u64::MAX`, exact `ListFrom::StartAfter` keys, 3-page cursor pagination (`StartAfter` → `Cursor` → `Cursor`), small pages, missing tail vs missing middle, junk keys, and truncated-without-cursor error.

### M1, m1–m8, and `rpl-entry-receipt/v1` rename
- **M1 (`674a1af`):** `sequence_and_receipt` (`frontend.rs:326-333`) returns `500` (`internal(...)`, no `rpl-leaf-index`) when an existing batch disagrees with the submitted entry/metadata.
- **m1 (`674a1af`):** `MAX_BATCH_OBJECT_LEN` checked up front in `BatchObject::from_bytes` (`batch.rs:241-243`); `BatchObject::new` enforces `batch.count <= MAX_BATCH_LEN` (`:199-201`).
- **m2 (`674a1af`):** `BatchObject` caches `BatchTree` (`batch.rs:157,205,295`), built once; `receipt_for` checks `tree_size` first (`frontend.rs:384`).
- **m3 (`be5404e`):** `tiles::leaf_hash_tiles` (`crates/rpl-tlog/src/tiles.rs:236-249`) uses one representative leaf per touched level-0 tile (`O(range / 256)`), with wide-range test coverage (`2^24` leaves).
- **m4 (`b293ede`, `c4e418e`):** Grease lines and `ignored_signers()` documented in `README.md:266-276`; asserted in `tests/e2e.rs:330-344`; `rpl-ops` checks the exact 256-ID set matching `tlog_checkpoint::gen_grease_signatures`, regenerating on collision in `keygen`/`dev-setup` and rejecting in `genesis`.
- **m5 (`c4e418e`):** `rpl-ops` reserves exact capacity up front in `Zeroizing<String>` and writes hex in place via `push_hex` (verified zero reallocation in both `keygen` and `dev_setup`); root `.gitignore` ignores `.dev.vars`, `.dev.vars.*`, and `.dev/`.
- **m6 (`b293ede`, `674a1af`):** `Cleaner` (`cleaner_do.rs:31-52`) uses `GENESIS.log_keys()` directly without reading `LOG_SIGNING_KEY` (failing closed if `len != 1`), `load_log_public_key` removed; `SUBMIT_TOKEN` wrapped in `Zeroizing` (`frontend.rs:219`).
- **m7 (`674a1af`):** Exactly one `Authorization` header required (`frontend.rs:115-119`), `WWW-Authenticate: Bearer` on `401` (`:99`), `GET /receipt/<index>` `200` carries `public, max-age=604800, immutable` and `Access-Control-Allow-Origin: *` while `POST /add-entry` and errors are `no-store` (`:89,166-177,194`), and `/tile/...` validates canonical paths via `Tile::from_path` round-trip (`:465-475`).
- **m8 (`4b51956`):** All three workflows declare `permissions: contents: read`; third-party actions in `rust.yml` are commit-SHA pinned; `worker-build --version` outputs `0.8.5` (verified locally), so `grep -qx '0.8.5'` guards reinstall accurately; `e2e.sh` sets `WRANGLER_SEND_METRICS=false`, `--no-live-reload`, and `curl --max-time 2`.
- **`rpl-entry-receipt/v1` rename (`be5404e`):** Consistent across `rpl-tlog`, `rpl-log-worker` (`application/vnd.rpl-entry-receipt.v1`), `tests/vectors/entry-receipt-v1.txt`, `CHANGELOG.md`, and READMEs; test explicitly rejects `rpl-receipt/v1`. No stale references remain.

---

## Minors

### m1. `rpl-ops keygen` validates `--origin` only after generating a key
- **Location:** `crates/rpl-ops/src/main.rs:196-199,218-223,236-237`
- **Problem:** `keygen(origin, out)` calls `new_log_key(origin)`, which generates a full code-1 composite key before `collides_with_grease` checks `KeyName::new(origin.to_owned())`. An invalid `--origin` still fails cleanly before writing the file, but pays keygen cost first.
- **Fix:** Validate `KeyName::new(origin.to_owned())` once at the start of `new_log_key` (before the `new_log_key_with` loop) and pass `&KeyName` into `collides_with_grease`.

# Fix round 1 (Neon's review: B1, M1–M3, m1–m8; the lead's triage and rulings)

Branch `worker/sequencer`, pushed (`bad1183..4b51956`). No PR, merge, tag or deploy.

```
be5404e rpl-tlog: rename the wire format to rpl-entry-receipt/v1; leaf_hash_tiles in O(range/256) (Neon m3)
0213f4e rpl-log-worker: create-only, verified receipt-batch writes (Neon B1)
674a1af rpl-log-worker: receipt lookup and HTTP fixes (Neon M1, M3, m1, m2, m7; m6 token)
b293ede rpl-log-worker: cached idle checkpoint signatures, P_batch (D53), Cleaner without the secret (Neon M2, m4, m6)
c4e418e rpl-ops: refuse grease-colliding log keys; secrets only in zeroizing buffers; root .gitignore (Neon m4, m5)
4b51956 CI and e2e.sh hardening (Neon m8)
```

## Finding → commit → tests

| Finding | Commit | Fix | Tests |
|---|---|---|---|
| **B1** overwrite race, unchecked existing object | `0213f4e` | New `src/batch_writer.rs`: `write_receipt_batch` over a `BatchStore` trait (R2 impl in `sequencer_do.rs`). Create-only write: `bucket.put(..).only_if(Conditional { etag_does_not_match: Some("*") })`; a lost put → re-fetch → check. `check_existing` verifies the kind-2 signature (`ReceiptBatch::open` with `WitnessPolicy::from_genesis(&GENESIS)`), origin, `first_index`, `count`, root, leaf hashes, `sequenced_at`, `merge_deadline`. Any failure → `error!` + callback error → the log stalls (safety over liveness). | `batch_writer::tests`: `writes_once_then_keeps_a_matching_object` (redelivery: no second put, bytes unchanged; empty round), `an_existing_object_that_differs_in_any_field_stalls_the_log` (sequenced_at, merge_deadline, first_index, count, batch_root, bad signature from a rogue key under the same binding, garbage: each refused, never overwritten, 0 puts), `a_lost_put_race_is_checked_not_overwritten` (same batch with another hedged signature → `LostRaceVerified`; another deadline → error, theirs kept), `inconsistent_tiles_or_checkpoints_are_errors` (size/origin mismatch, overflow, > MAX_BATCH_LEN, corrupted hash tile). Conditional put semantics checked against Miniflare's R2 directly (second `etagDoesNotMatch: "*"` put returns null, first value kept). |
| **M1** 503 on batch/entry mismatch | `674a1af` | `sequence_and_receipt`: existing batch without this entry at that index → `internal(..)` = 500 + `error!`, no `rpl-leaf-index`. | covered by code path; e2e unchanged (never triggers) |
| **M2** idle-round signing; D53 docs | `b293ede` | `RplCheckpointSource` caches the last signed text + lines (`RefCell`, memory only); byte-identical text → cached lines, no signing. Config field renamed `sequence_interval_millis` → `p_batch_millis` (`P_batch`, `0 < P_batch` validated; `≤ P_seal_min` once set). `config.rs` and README now describe batches vs seals (D53), only seals count, the "open spec item" note is gone; README documents Azul's per-round storage work and recommends a **production `P_batch` floor of 5 s** (labelled a deployment recommendation, not a SPEC value). `max_sequence_skips` doc notes Azul still closes an empty round every `skips + 1` alarms. | `signer::tests::idle_checkpoints_reuse_the_cached_signature` (same text twice → identical lines, 1 signing, verifies; other size or root → new signing; foreign origin refused without touching the cache). e2e: two checkpoints of the same tree ~2.5 s apart share the log signature line, notes differ (grease). |
| **M3** lookup untested; truncated listing; missing middle batch | `674a1af` | `batch::find_batch_start(index, list)` over `ListFrom`/`ListPage` (R2 adapter `frontend::list_batches`), returns `Lookup { candidate, later_exists }`; truncated page without cursor → error. `receipt_for`: 404 first if `index ≥ tree size`; contained → 200; `later_exists` → 500 + `error!`; else 503. | `batch::tests::lookup_windows_and_boundaries` (0, 2499, 2500, 2501, `u64::MAX`; `start_after` keys asserted; full-size batch at `index − 2499`), `lookup_follows_cursors_across_pages` (3000 batches, 3 pages: `StartAfter(key(499))`, `Cursor(1500)`, `Cursor(2500)`; small pages), `lookup_reports_missing_batches` (empty, out-of-window, missing tail = pending, missing middle = `later_exists`, junk keys ignored), `a_truncated_listing_without_a_cursor_is_an_error` |
| **m1** object length cap, count ≤ 2500 | `674a1af` | `MAX_BATCH_OBJECT_LEN` checked first in `from_bytes`; `new` rejects `count > MAX_BATCH_LEN`. | `objects_are_checked` (oversize → "too long") |
| **m2** duplicate tree build, 404 cost | `674a1af` | `BatchObject` keeps its `BatchTree` (built once in `new`); `receipt()` uses it; `receipt_for` reads the checkpoint first and 404s before any list or download. | existing `objects_round_trip_and_give_verifiable_receipts` |
| **m3** `leaf_hash_tiles` O(range) | `be5404e` | One representative leaf per touched level-0 tile, as `entry_tiles`. | `leaf_hashes_from_hash_tiles` still proves every planned tile needed; new: a 2^24-leaf range plans 65 536–65 836 tiles |
| **m4** grease lines | `b293ede`, `c4e418e` | README "Grease signature lines" section (`ignored_signers()` holds the origin on every checkpoint). e2e asserts `invalid_signers()` empty and the origin in `ignored_signers()`. `rpl-ops`: `keygen` now takes `--origin` (the note key ID depends on it) and regenerates on a collision with Azul's 256 grease IDs, `dev-setup` regenerates, `genesis` rejects. | e2e; `rpl-ops` `grease_key_ids_match_azul`, `colliding_keys_are_regenerated_or_rejected` |
| **m5** zeroization in rpl-ops; root .gitignore | `c4e418e` | Hex pushed in place into `Zeroizing<String>` buffers reserved up front (`push_hex`) for the key file and `.dev.vars`; no `format!`/temporaries with secrets. Root `.gitignore`: `.dev.vars`, `.dev.vars.*`, `.dev/`. | `hex_into_zeroizing_buffers_without_reallocating`; existing keygen/dev-setup tests |
| **m6** Cleaner reads the secret; token not zeroized | `b293ede`, `674a1af` | Cleaner builds its verifier from `GENESIS.log_keys()` (exactly one, else fails closed until rotation is designed), never reads `LOG_SIGNING_KEY`; `load_log_public_key` removed. `SUBMIT_TOKEN` held in `Zeroizing<String>`. | wasm + native clippy; e2e (Cleaner runs under wrangler dev) |
| **m7** HTTP hardening | `674a1af` | Exactly one `Authorization` header; 401 has `WWW-Authenticate: Bearer`; `GET /receipt/<i>` 200 → `public, max-age=604800, immutable` + `Access-Control-Allow-Origin: *`; 404/503/500 and the add-entry response `no-store`; `/tile/...` only canonical tile paths (`tlog_tiles::Tile::from_path` round trip), else 404. | `auth_fails_closed_and_needs_the_exact_bearer_token` (two headers refused, even both right; WWW-Authenticate), `receipt_responses_cache_only_when_public`, `tile_paths_are_validated`; e2e asserts the GET receipt headers |
| **m8** CI / e2e.sh | `4b51956` | `permissions: contents: read` in rust/lean/quint workflows; `dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable` (with explicit `toolchain: stable`), `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3` (lean/quint use only GitHub's `actions/*`); worker-build install guarded by `worker-build --version | grep -qx 0.8.5` in CI and wrangler.jsonc; e2e.sh: `curl --max-time 2`, `WRANGLER_SEND_METRICS=false`, `--no-live-reload`. | YAML parsed (ruby); e2e run |
| **Q1 rename** | `be5404e` | `rpl-entry-receipt/v1` everywhere; vector file `tests/vectors/entry-receipt-v1.txt` (regenerated); CHANGELOG; content type `application/vnd.rpl-entry-receipt.v1`. Historical references to v0.2's `rpl-receipt/v1` (v0.3.0 CHANGELOG entry, v0.2 tests, review docs, Quint README) left as they are. | new: the old name `rpl-receipt/v1` is rejected as malformed |
| Key custody (Q5) | `b293ede` | README keeps it as an open item, decided at deployment with the CTO; secret now read only by the Sequencer. | — |

## Re-run (final tree `4b51956`, stable 1.100.0)

```
$ cargo fmt --all --check                                              -> PASS
$ cargo clippy --workspace --all-targets --all-features -- -D warnings  -> PASS
$ cargo clippy --workspace --all-targets -- -D warnings                 -> PASS
$ cargo test --workspace --all-features                                -> PASS: 150 passed, 0 failed, 1 ignored (e2e)
    (rpl-ops 7 → 10, rpl-log-worker unit 11 → 22)
$ RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps            -> PASS
$ cargo build --target wasm32-unknown-unknown -p rpl-tlog -p rpl-sig    -> PASS
$ cargo clippy --target wasm32-unknown-unknown -p rpl-log-worker -- -D warnings -> PASS
$ (cd crates/rpl-log-worker && DEPLOY_ENV=dev worker-build --release)    -> PASS
$ cargo +1.88 check --workspace --all-targets --all-features            -> PASS
```

`scripts/e2e.sh` (fresh build dir):

```
running 1 test
auth: wrong or missing token -> 401; oversize and empty entries -> 400
submitted 26 entries concurrently (25 distinct, one of 65535 bytes, one twice)
26 receipts open under the genesis; P_mmd = 60000 ms; the duplicate got the same receipt
GET /receipt/<index> returns the same bytes for every entry
3 later entries: 3 later batches, each found by GET /receipt/<index>
checkpoint size 29 opens under the genesis; invalid_signers empty, ignored_signers ["rpl-dev.example/log"] (Azul's grease)
idle rounds: the same log signature line, fresh grease lines
all 28 entries are included in the checkpoint; leaf 0 is the genesis
receipt batch 0: 26 entries, root matches
unsequenced index -> 404; malformed index -> 400
test sequencer_end_to_end ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.61s
```

No wrangler/workerd process left afterwards; the temporary state directory was removed.

## Notes and remaining items

- **"Byte-identical idle checkpoints"** holds for the log's signature line only: Azul's
  `sign_checkpoint` adds fresh random grease lines every round, so the whole note still differs
  (the e2e test asserts both). Making the whole note identical would need Azul to skip grease or
  skip idle rounds (a fork or upstream change), which the triage ruled out.
- **R2 `etagDoesNotMatch: "*"`** is verified against Miniflare, not production R2; confirm on real
  R2 before deployment (Cloudflare documents conditional puts; the wildcard is HTTP's
  `If-None-Match: *` semantics).
- **`P_batch` floor of 5 s** is my deployment recommendation (signing headroom and idle-round
  storage writes), labelled as such; the CTO sets `P_batch`.
- **Config rename**: `sequence_interval_millis` is now `p_batch_millis` (config.dev.json and
  README updated); a breaking change for any local config, none exist outside the repo.
- **`keygen` now requires `--origin`** (the note key ID, and so the grease check, depends on it).
- The CI e2e job and the SHA-pinned actions still haven't run on GitHub Actions (no PR).

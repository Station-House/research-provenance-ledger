# Fix Report: `rpl-tlog` v0.2.0

Implemented the triaged review findings from `review/FIX-BRIEF.md` on branch `fix/v0.2.0`, bumped the workspace version to `0.2.0`, and updated crate and README status documentation. `SPEC.md` and `review/azul/` were left untouched.

---

## Commits on `fix/v0.2.0`

- **`b6d2546`** — `rpl-tlog: implement v0.2.0 review fixes (B1-B7, M1-M7, Minors 1-7)`
- *(followed by the commit adding this `review/FIX-REPORT.md`)*

---

## Per-Finding Summary

### Blockers

- **B1 (`crates/rpl-tlog/src/time.rs`):** Rewrote `committed_before(cp, deadline, margin_ms)` to compute `t.checked_add(999).and_then(|u| u.checked_add(margin_ms)).is_some_and(|b| b < deadline)` so it accounts for `cosignature/v1` second-granularity floor truncation, enforces strict `<`, and returns `Some(false)` on overflow (`None` when unwitnessed). Rewrote the doc comment to drop the `margin + 1` advice and document `margin_ms` for `P_clock_skew` / `Δ_R`.
- **B2 (`crates/rpl-tlog/src/witness.rs`):** Added a local documented helper `extract_cosign_timestamp_millis` that avoids calling Azul's `CosignatureV1NoteVerifier::extract_timestamp_millis` for 72-byte `cosignature/v1` signatures: after signature verification it reads the big-endian `u64` seconds prefix and applies `checked_mul(1000)`, skipping the cosignature and recording the signer in `invalid_signers` on overflow. Added a regression test (`b2_crafted_overflowing_timestamp_is_skipped_not_panicking`) using a validly signed `ts = u64::MAX / 1000 + 1`.
- **B3 (`crates/rpl-tlog/src/client.rs`):** Changed `ClientState::gate` to take `&mut self` and record `Alarm::Clash` (and `Alarm::WrongLog`) as sticky alarms before returning `Ok(Gate::Refuse(alarm))`.
- **B4 (`crates/rpl-tlog/src/client.rs`):**
  - Replaced `mirror_seen: Vec<Checkpoint>` with compact pin fields `mirror_len: u64`, `mirror_head: Option<Checkpoint>`, `mirror_chain: [u8; 32]` (SHA-256 chain starting at `[0u8; 32]` over C2SP checkpoint text `<origin>\n<size>\n<base64(root)>\n`), and `mirror_max: Option<Checkpoint>`.
  - Changed `ClientState::compare` to `compare(&mut self, start: u64, entries: &[CosignedCheckpoint], proofs) -> Result<CompareVerdict, CompareError<P::Error>>`:
    - `start == 0`: full SHA-256 chain check over `0..mirror_len` (shortened mirror or changed entry raises `Alarm::MirrorRewritten`).
    - `0 < start < mirror_len`: head-only check requiring `entries` to cover `mirror_len - 1` and match `mirror_head` (documented that a partial fetch checks only the head; full check or authenticated mirror covers earlier entries).
    - `start >= mirror_len` (when `start > 0`) or `entries` not reaching `mirror_len - 1`: returns `Err(CompareError::Range { .. })`, keeping proof-source errors in `CompareError::Proof(E)`.
  - Added `ClientState::compare_plan`, `ClientState::serve_plan`, and `ClientState::gate_plan`, skipping size-0 and equal-size pairs and deduplicating planned proofs. Tested that filling `ProofCache` from the plan makes `compare`/`serve`/`gate` succeed without `MissingProof`.
  - Updated `ClientSnapshot` to store the compact pin (no full mirror list).
- **B5 (`crates/rpl-tlog/src/tiles.rs`):**
  - Added `TileError` (`MissingTile(TilePath)`, `MalformedBundle`, `InconsistentRoot`, `InvalidRange`, `Tlog(TlogError)`).
  - Updated `consistency_tiles`, `inclusion_tiles`, and `entry_bundles` to return `Result<Vec<TilePath>, TileError>`, and added `entry_tiles(range, size) -> Result<Vec<TilePath>, TileError>`.
  - Added `TileSet::{contains, get}` and updated `TileSet::{consistency_proof, inclusion_proof, entries}` to return `Result<_, TileError>`.
  - Implemented `ConsistencyProofs for TileSet` (`type Error = TileError`), propagating `MissingTile` and mapping `InconsistentRoot` to `Ok(None)`. Bodies remain `todo!()` as specified.
- **B6 (`crates/rpl-tlog/Cargo.toml`, `crates/rpl-tlog/src/lib.rs`, `crates/rpl-tlog/src/witness.rs`):**
  - Moved `tlog_cosignature` to `[dependencies]` and re-exported `NoteVerifier` (and `NoteSigner`).
  - Stored verifiers as `Box<dyn NoteVerifier + Send + Sync>` in internal maps keyed by `(KeyName, u32)` so `WitnessPolicy: Send + Sync` (verified by compile-time assertion test).
  - Supported multiple log keys and multiple keys per witness name (key rotation), counting distinct witness names as `n` and rejecting duplicate `(name, id)` keys, witness names colliding with log names, empty/multiline origins, `k > n`, and `2k <= n` (when `n > 0`).
  - Added `WitnessPolicy::from_vkeys(origin, log_vkeys, witness_vkeys, k)` parsing Ed25519 log vkeys and `cosignature/v1` witness vkeys.
- **B7 (`crates/rpl-tlog/src/witness.rs`, `crates/rpl-tlog/src/checkpoint.rs`, `crates/rpl-tlog/src/client.rs`):**
  - `WitnessPolicy::open` rejects `size == 0` with `root != EMPTY_HASH` (`WitnessError::MalformedCheckpoint`).
  - `verify_extends` checks `old.origin == new.origin && old.size <= new.size` and delegates directly to `tlog_core::verify_consistency_proof` (verified to handle equal sizes with empty proof, reject non-empty proofs at equal sizes, and enforce `EMPTY_HASH` at size 0).
  - `client::extends` enforces the same size-0 `EMPTY_HASH` rules before returning `Ok(true)`.

### Major

- **M1 (`crates/rpl-tlog/src/witness.rs`):** Replaced `Note::verify` in `WitnessPolicy::open` with per-line signature verification against the policy's log and witness maps. Invalid signature lines (or overflowing timestamps) are skipped and their key names are returned via `CosignedCheckpoint::invalid_signers()`; unknown keys are ignored. Witness timestamps across multiple keys for the same witness take `max`, making `open` order-independent. Tested with corrupted known-witness lines in varying positions and grease/unknown keys.
- **M2 (`crates/rpl-tlog/src/client.rs`):**
  - Added `Alarm::WrongLog { checkpoint }` and enforced origin checks in `serve`, `compare`, and `gate`.
  - Stored `origin` on `ClientState` and `ClientSnapshot` with `origin()` accessors.
  - Made `compare` return `CompareVerdict::Alarm(first_alarm)` instead of `Verified`, `Pending`, or `NothingHeld` whenever a sticky alarm already exists (while still recording new alarms like `Clash`).
  - Guarded `checked = true` on `latest.size > 0` across all compare alarm paths, including `MirrorRewritten`.
- **M3 (`crates/rpl-tlog/src/time.rs`):** Deferred as instructed; added a `// TODO(O23)` comment in `time.rs`.
- **M4 (`crates/rpl-tlog/src/receipt.rs`):**
  - Defined `rpl-receipt/v1` as a C2SP signed note with text `rpl-receipt/v1\n<origin>\n<leaf_index>\n<base64 entry_hash>\n<sequenced_at ms>\n<merge_deadline ms>\n`.
  - Implemented `Receipt::{to_text, sign(signer: &dyn NoteSigner), open(bytes, policy) -> Result<Receipt, ReceiptError>}` and `Receipt::check_terms(p_mmd_ms, now, skew_ms)` (overflow-free via `u128` and `abs_diff`).
  - Updated `receipt_status(receipt, cp: &CosignedCheckpoint, inclusion, now)` to judge `Overdue` by `latest_cosign_time > merge_deadline` for witnessed checkpoints and `now > merge_deadline` for unwitnessed checkpoints (returning `Pending` on foreign-origin checkpoints).
  - Implemented `Eq` for `Receipt`.
- **M5 (`crates/rpl-tlog/src/client.rs`):**
  - Updated `ClientState::serve` to take `now: UnixMillis`, anchoring `unverified_since = Some(now)` on the first acceptance from genesis or after `Verified`, without resetting it on later acceptances, and clearing it on `Verified`.
  - Updated `ClientState::check_overdue(&mut self, now, bound_ms)` to use `unverified_since` and persisted `unverified_since` in `ClientSnapshot`.
  - Added `record_alarm` deduplication so identical alarms are never pushed twice.
- **M6 (`crates/rpl-tlog/Cargo.toml`, `crates/rpl-tlog/src/lib.rs`, `crates/rpl-tlog/src/client.rs`, `checkpoint.rs`, `receipt.rs`):**
  - Marked `ClientSnapshot` `#[non_exhaustive]` with private fields and read accessors.
  - Added optional `serde` feature deriving `Serialize`/`Deserialize` on `ClientSnapshot`, `Checkpoint`, `Alarm`, and `Receipt` (using a `[u8; 32]` adapter `hash_serde` for `Hash`).
  - Added a self-contained serde round-trip test under `#[cfg(feature = "serde")]` in `crates/rpl-tlog/tests/v0_2_0.rs` (since `serde_json` is not vendored).
- **M7 (`crates/rpl-tlog/tests/model_runs.rs`, `crates/rpl-tlog/tests/v0_2_0.rs`):** Updated all 19 Quint model-run tests to v0.2.0 and added 19 targeted tests (18 default + 1 under `--features serde`) covering all 13 review mutants and every new behavior above.

### Minors

- **Minor 1:** Implemented `TileSet::{contains, get}`.
- **Minor 2:** Included `origin` in `ProofCache`'s key (`ProofKey`) and avoided redundant proof direction queries in `compare`, `serve`, and `gate`.
- **Minor 3:** Implemented `Eq` for `Receipt`; retained `&proof.to_vec()` because Azul's `verify_inclusion_proof` takes `&Proof`.
- **Minor 4:** Implemented `Display` and `std::error::Error` for `Alarm`, `Debug` and `origin()` for `WitnessPolicy`, and `origin()`, `is_alarmed()`, `mirror_len()`, `mirror_head()`, `mirror_chain()`, `mirror_max()`, and `unverified_since()` on `ClientState`.
- **Minor 5:** Switched mirror positions and lengths to `u64` in `mirror.rs` and `client.rs`.
- **Minor 6:** Rejected empty and multi-line origins in `WitnessPolicy::new`.
- **Minor 7:** `MirrorRewritten` sets `checked = true` when `latest.size > 0`; documented that the pin covers `(origin, size, root)` only (cosignature swaps are not a rewrite).
- **Minor 8:** Kept `memlog` public and documented it as the reference log fixture for tests and model conformance.

### Also

- Bumped workspace version in `Cargo.toml` to `0.2.0` and updated `crates/rpl-tlog/src/lib.rs` and `README.md` status lines to API v0.2.0 (`tlog-api-v0.2.0`).

---

## Toolchain Verification Results

All commands were run offline with `PATH=/opt/homebrew/opt/rustup/bin:$PATH` and `CARGO_HOME=$PWD/.cargo-home`:

| Command | Result |
|---|---|
| `cargo test --offline` | **PASS** (19 `model_runs` + 18 `v0_2_0` = 37 passed, 0 failed) |
| `cargo test --offline --features serde` | **PASS** (19 `model_runs` + 19 `v0_2_0` including `serde_roundtrip` = 38 passed, 0 failed) |
| `cargo clippy --offline --all-targets -- -D warnings` | **PASS** (0 warnings; also passed with `--features serde`) |
| `cargo fmt --all` (`cargo fmt --all -- --check`) | **PASS** (clean) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps` | **PASS** (0 warnings; also passed with `--features serde`) |
| `cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog` | **PASS** (clean; also passed with `--features serde`) |

---

## Mutation Spot-Check (`client.rs` and `witness.rs`)

Ran an automated mutation spot-check of 32 targeted mutants (22 in `client.rs`, 10 in `witness.rs`) against `cargo test --offline --features serde` (with baseline verification before mutating):

- **Initial run:** 2 survivors were detected:
  1. `C21` (`check_overdue` deleting the `self.checked ||` guard survived because `Verified` also clears `unverified_since = None`; the guard only matters when `checked` becomes `true` via an alarm while `unverified_since` is `Some`).
  2. `W8` (`WitnessPolicy::open` changing `.max(t)` to `.min(t)` when merging timestamps across multiple keys of the same witness).
- **After adding targeted tests for both:**
  - **Result: 32 killed, 0 survived** across:
    - `client.rs`: size-0 `EMPTY_HASH` checks (`old` and `new`), `serve` origin check / `Unchanged` shortcut / `checked = false` / `unverified_since` anchoring, `record_alarm` dedup, `verify_mirror_pin` full chain check / partial head check / `start >= mirror_len` boundary, `compare` foreign `WrongLog` / out-of-order smaller entry fork / larger entry fork / `top < latest` clash / sticky alarm blocking `Verified`, `Pending`, and `NothingHeld` / `checked` guard on `latest.size > 0`, `gate` sticky `Clash` (both `cp.size <= top.size` and `cp.size > top.size`) / `WrongLog` origin check, and `check_overdue` `<=` boundary and `self.checked` guard.
    - `witness.rs`: `WitnessPolicy::new` multiline origin / witness-shares-log-name / `2k > n` boundary, and `WitnessPolicy::open` empty-tree `EMPTY_HASH` / origin mismatch / `checked_mul(1000)` overflow protection / `invalid_signers` recording / multi-key witness max timestamp / missing log signature / `k` threshold boundary.

---

## Items Not Done / Notes

- None of the accepted items were left undone.
- `serde_json` is not in `review/vendor`, so the `--features serde` round-trip test uses a self-contained in-test `Serializer`/`Deserializer` value AST to verify `Serialize` and `Deserialize` across `Checkpoint`, `Receipt`, all six `Alarm` variants, and `ClientSnapshot` (`restore` equality).

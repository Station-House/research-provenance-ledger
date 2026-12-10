# Review: seal records (D57, A′) and `POST /seal` (`rust/seal-records`, head `1e9e9e9`)

**Verdict: Request changes** (1 blocker, 1 major, 5 minors, 2 nits).

Reviewed `git diff origin/main...HEAD` (five commits: `2449a85`, `03036d4`, `05a96f3`, `e73ebc9`, `1e9e9e9`, covering `rpl-tlog` 0.4.1, `rpl-ops` 0.1.1, `rpl-log-worker` 0.2.0, and `rpl-tsa` docs) against `SPEC.md` v0.3.4 (`origin/main:SPEC.md` §7.1–§7.3, §7.8, O23, D53–D58) and `origin/main:docs/reviews/spec-v0.3.4/CONFIRM.md` §1. `cargo` is unavailable in this sandbox (`operation not permitted`), so this review is by thorough static reading.

The core wire formats, signature-kind separation, alarm taxonomy, auth gating, and Worker floor-before-append architecture are cleanly designed and well-structured. Two soundness gaps need fixing before merge: `SealScanner::observe` does not authenticate non-seal entries or enforce contiguous scanning from index 0 (enabling seal suppression and bypassing Decision (c)'s `AttestedTimes` gate), and `SealGate` releases its lock on request cancellation while a seal record remains unsequenced in Azul's pool.

---

## Blockers

### B1. `SealScanner::observe` skips inclusion/bounds checks on non-seal entries and permits index gaps, enabling seal suppression and bypassing the `AttestedTimes` gate
- **Location:** `crates/rpl-tlog/src/seal.rs:1338-1376`
- **Failure scenario:**
  1. **Seal suppression against a streaming verifier:** In `SealScanner::observe`, `if !entry.starts_with(SEAL_RECORD_MAGIC)` (`:1346-1349`) updates `self.last = Some(leaf_index)` and returns `Ok(SealVerdict::NotASealRecord)` **before** `check_covered(&self.head, leaf_index, &record_hash(entry), inclusion)?` (`:1350`). An honest verifier streaming `0..M.size` from an untrusted mirror or log server (the exact loop in `crates/rpl-tlog/tests/v0_4_1.rs:1108-1124`) expects `observe` to authenticate every entry against `M` via `inclusion`. A dishonest operator/mirror can replace the first valid seal record `R1` at index `i1` (sealing `S` with times `t1`) with `b"not a seal"` and an empty/forged `inclusion` proof. `observe` silently accepts it, advances `self.last`, and later counts a duplicate valid record `R2` at `i2 > i1` (with times `t2`) with **no alarm**, causing verifiers to disagree on `T_ckpt`/`T_late` and O3/O9a verdicts. Likewise, passing any non-seal entry with `leaf_index >= head.size` (e.g. `u64::MAX`) succeeds and permanently wedges the scanner.
  2. **Bypass of Decision (c) (`AttestedTimes` gate):** `check_order` (`:1368-1376`) checks only `leaf_index > previous`, not contiguous `0, 1, 2, ...`. Any caller can instantiate `SealScanner::new(&policy, &m)?` and call `observe(i2, r2, &inc, Some((root, &cons)))` directly on a single record `r2` without ever observing `0..i2`, obtaining a `SealAttestedCheckpoint` (implementing `AttestedTimes`) for an uncounted duplicate record. Because a `tlog-tiles` Merkle tree has no index of seal records, there is no cryptographic way to prove an earlier leaf was not a seal record without verifying its inclusion in `M`.
- **Concrete fix:**
  1. Enforce contiguous observation starting from `0` in `observe`: compute `let expected = match self.last { None => 0, Some(prev) => prev.checked_add(1).ok_or(...)? };` and return `Err(SealError::OutOfOrder { ... })` if `leaf_index != expected`.
  2. Call `check_covered(&self.head, leaf_index, &record_hash(entry), inclusion)?` **before** checking `entry.starts_with(SEAL_RECORD_MAGIC)` so every observed entry is proven at `leaf_index < head.size` in `M`.
  3. Update `SealScanner`'s docs (`seal.rs:1283-1285, 1334-1335`) and `tests/v0_4_1.rs:1401-1460`, adding regression tests proving that (a) substituting a non-seal entry with a bad inclusion proof fails with `InvalidInclusion`, (b) `leaf_index >= head.size` on a non-seal entry fails with `NotCovered`, and (c) skipping index 0 fails with `OutOfOrder`.

---

## Majors

### M1. `SealGate` releases on request cancellation while a seal record remains unsequenced in Azul's pool
- **Location:** `crates/rpl-log-worker/src/seal.rs:30-32, 119-144, 242-247, 321-336`; `crates/rpl-log-worker/src/sequencer_do.rs:98-111, 179-204`
- **Failure scenario:**
  `Sealer::seal_exclusive` writes `floor.put_floor(s1).await` (`seal.rs:321`) and then calls `appender.append(record_s1).await` (`:327`), which calls `self.0.fetch(req).await` (`sequencer_do.rs:197`). Inside Azul's `GenericSequencer`, that call inserts `record_s1` into the in-memory pool and suspends waiting for the next `alarm()` round (`P_batch`, or longer when `max_sequence_skips > 0` or a receipt-batch callback retry is stalling). If the operator's HTTP request times out or disconnects before `alarm()` fires, the DO `fetch` future is dropped and `SealPass::drop` immediately resets `self.gate.busy = false` — while `record_s1` is **still queued in Azul's pool**. If the operator then sends `POST /seal` for a larger checkpoint `s2 > s1` before that round closes, `SealGate` admits it, `put_floor(s2)` succeeds, and `record_s2` enters the **same** Azul pool alongside `record_s1`.
  This violates `seal.rs:30-32`'s stated invariant (*"a second request while one is in flight (across all of its awaits, including the wait for its sequencing round) is refused with 409, never queued"*) and couples monotonicity of logged seal sizes to an untested internal detail of Azul's `PoolState` (FIFO drain order). If Azul ever drains or orders a pool non-FIFO (e.g., keyed by `LookupKey` = SHA-256), `record_s2` can be sequenced before `record_s1`, causing an honest sequencer to publish self-verifying `SealAlarm::NonIncreasing` evidence of operator misbehaviour.
- **Concrete fix:**
  Add a second latch on `SealGate` (e.g., `pooled: Cell<bool>`) set immediately before `appender.append(...)` (after `put_floor`), refusing `try_enter()` with `409` while `busy || pooled`. Clear `pooled` when `appender.append(...)` returns `Ok(_)` (or synchronous `429`, where nothing entered the pool), **and** clear `pooled` in `Sequencer::alarm()` (`sequencer_do.rs:106-111`) after `running.seq.alarm().await` succeeds (having closed the round and drained the pool; if `max_sequence_skips > 0`, clear only once the tree size has advanced past the pre-append size). Add a unit test in `crates/rpl-log-worker/src/seal.rs` that polls a `seal_async` future into `append`, drops it, and asserts a second `seal_async` gets `409` until the round completes.

---

## Minors

### m1. `SealScanner::scan_tiles` (and `observe` at index 0) does not verify that leaf 0 matches `policy.genesis_pin()` (SPEC §7.8)
- **Location:** `crates/rpl-tlog/src/seal.rs:1527-1545` (and `observe` at `:1338-1366`)
- **Failure scenario:** SPEC §7.8 requires a verifier to check that the genesis is leaf 0 of every seal it accepts. `SealScanner::scan_tiles` already fetches, parses, and Merkle-authenticates `entries[0]` against `head.root` (`:1537`), and already holds `policy.genesis_pin()`, yet never checks `record_hash(&entries[0]) == *policy.genesis_pin()`. A caller that opens a mirrored checkpoint with `policy.open(&note)` and runs `SealScanner::scan_tiles(&policy, &mirrored, &tiles)` directly (matching `crates/rpl-log-worker/tests/e2e.rs:701-720` and `crates/rpl-tlog/tests/v0_4_1.rs:633-647`) without a separate `is_entry_zero_of` check will count seals from a tree whose leaf 0 is not the genesis.
- **Concrete fix:** In `scan_tiles`, after `let entries = tiles.entries(&head, 0..head.size)?;`, verify `if record_hash(&entries[0]) != *policy.genesis_pin() { return Err(ScanError::Seal(SealError::BindingMismatch)); }` (or add a dedicated `SealError::GenesisMismatch` variant). Once B1 enforces contiguous `observe` from 0, perform the same check at `leaf_index == 0` in `observe`.

### m2. `TileSet::root_at` accepts a malformed empty checkpoint (`cp.size == 0` with `cp.root != EMPTY_HASH`)
- **Location:** `crates/rpl-tlog/src/tiles.rs:343-357`
- **Failure scenario:** `TileSet::root_at` checks `if size == cp.size { return Ok(cp.root); }` (`:348-350`) before `if size == 0 { return Ok(EMPTY_HASH); }` (`:351-353`). Calling `tiles.root_at(&Checkpoint { origin, size: 0, root: Hash([1; 32]) }, 0)` returns `Ok(Hash([1; 32]))` instead of `Err(TileError::InconsistentRoot)`, diverging from `TileSet::consistency_proof` (`tiles.rs:312-317`) and SPEC O27 (`size = 0 ⇒ root = EMPTY_HASH`). (`WitnessPolicy::open`, `Sealer`, and `SealScanner` currently prevent this case from reaching `root_at`, but `root_at` is a public `TileSet` method.)
- **Concrete fix:** Add `if cp.size == 0 && cp.root != EMPTY_HASH { return Err(TileError::InconsistentRoot); }` before line 348.

### m3. `VerifiedSealRecord::times_by_authority()` exposes raw timestamps on the "no-times" type, weakening Decision (c)
- **Location:** `crates/rpl-tlog/src/seal.rs:1094-1101` (contrast `crates/rpl-tlog/src/time.rs:36`, `crates/rpl-tlog/src/seal.rs:36`, `crates/rpl-tlog/tests/v0_4_1.rs:1670-1677`)
- **Failure scenario:** `time.rs:36` states *"a merely valid record, `VerifiedSealRecord`, has no times"*, yet `VerifiedSealRecord::times_by_authority(&self) -> BTreeMap<&str, UnixMillis>` directly exposes the record's `genTime`s with no warning that the record has not been shown to count (and `rpl_tlog::time::lower_median` is `pub`). A caller holding only a `VerifiedSealRecord` can easily feed its `times_by_authority()` into `lower_median` or O3/O9a logic on an uncounted duplicate record.
- **Concrete fix:** Remove `times_by_authority()` from `VerifiedSealRecord` and keep it only on `SealAttestedCheckpoint`. Document clearly on `VerifiedSealRecord::attestations()` that these are raw attestations from an uncounted record and must not be used for `T_ckpt`, `T_late`, O3, or O9a.

### m4. Missing test coverage on `TileSet::root_at`, Worker tile/head edge cases, parsing strictness, and O3/replacement on counted seals
- **Location:** `crates/rpl-tlog/tests/v0_4_1.rs:272-461, 1463-1499, 1690-1740`; `crates/rpl-log-worker/src/seal.rs:566-802`
- **Failure scenario:** Several security-relevant edge cases are untested:
  1. `TileSet::root_at` is only tested at `(260, 307)` and `(0, 307)` (`v0_4_1.rs:1495-1497`); there are no tests for `size == cp.size`, exact tile boundaries (`size = 1, 255, 256, 257` in a `307`-entry tree, and a full-tile `tree_size = 256` with no partial tile), `cp.size == 0` with non-empty root, or a **tampered hash tile** returning `TileError::InconsistentRoot`.
  2. Worker `seal.rs` unit tests never exercise `sealed.size == head.size` (valid and forged root), multi-tile trees (`> 256` entries), a corrupted hash tile in `Fake::objects`, or a forged/wrong-key `"checkpoint"` object in R2.
  3. Parsing tests in `v0_4_1.rs` do not test non-canonical base64 trailing bits (e.g., a 44-char base64 string whose last non-`=` character has non-zero unused bits) or `\r\n` line endings in `rpl-seal-record/v1` headers (`n`, lengths, separator).
  4. `v0_4_1.rs` tests `receipt_status` on `SealAttestedCheckpoint`, but does not test `committed_before` (O3) or `receipt_status_with_leaf` (pre-deadline replacement) on `SealAttestedCheckpoint`.
- **Concrete fix:** Add targeted unit/integration tests for each of the four groups above.

### m5. Misleading / stale documentation in `rpl-log-worker`
- **Location:** `crates/rpl-log-worker/README.md:296-299`; `crates/rpl-log-worker/src/frontend.rs:118`
- **Failure scenario:**
  1. `README.md:296-299` still states that the Worker's build includes `rsa`, `p384`, `x509-cert`, and `der` *"which it doesn't use; they could be put behind an `rpl-tlog` feature later if the bundle size matters"*. Since `POST /seal` now calls `SealRequest::check_for_append` → `rpl_tsa::verify_token` inside the Sequencer DO, those crates are actively used at runtime in TSA-phase Worker builds.
  2. `frontend.rs:118` documents `authorized()` as checking `Authorization: Bearer <SUBMIT_TOKEN>`, though it is now shared by `SUBMIT_TOKEN` and `SEAL_TOKEN`.
- **Concrete fix:** Update `README.md:296-299` to state that `rpl-tsa` and its crypto crates are used by `POST /seal` in the timestamp-authority phase (only optional for witnessed-phase-only builds), and change `<SUBMIT_TOKEN>` to `<token>` in `frontend.rs:118`.

---

## Nits

### n1. Redundant token hashing and unchecked `usize` addition in `SealRequest::record_len`; pre-check allocation size in `from_parts`/`to_bytes`
- **Location:** `crates/rpl-tlog/src/seal.rs:530-550, 590-605, 624-631, 766-775`
- **Failure scenario:** `SealRequest::record_len` calls `self.note_text().len()`, which computes SHA-256 over every token and allocates a `String` solely to measure a length that is a closed-form function of `origin.len()`, `size`, and `tokens.len()` (every hash line is 45 bytes), causing `SealRequest::sign` to hash all tokens twice; it also uses unchecked `+` on `usize` (potential wrap on 32-bit `wasm32` for huge in-memory `SealRequest`s). Similarly, `SealRecord::from_parts` and `SealRequest::to_bytes` build the full `Vec<u8>` before checking `MAX_SEAL_RECORD_LEN`.
- **Concrete fix:** Compute the note text length analytically with `saturating_add` in `record_len`, and check the total byte length before allocating in `from_parts` and `to_bytes`.

### n2. `rpl_ops::test_only_tsas` visibility and directory-entry error handling
- **Location:** `crates/rpl-ops/src/main.rs:343-348`
- **Failure scenario:** `test_only_tsas` is `pub fn` in a binary crate, silently drops `read_dir` entry errors via `.filter_map(|e| e.ok()...)`, and does not filter for `p.is_file()`.
- **Concrete fix:** Make it `fn`, propagate `read_dir` item `Err`s, and skip non-files (or error clearly on directories ending in `.cer`).

---

## Checked and found sound

- **Framing & anti-replay (`add-entry` vs `SealScanner`):** `POST /add-entry` (`crates/rpl-log-worker/src/frontend.rs:259-261`) checks `is_reserved_entry(&data)` (`entry.starts_with(b"rpl-seal-record/")`) on the raw body bytes **before** touching KV dedup or routing to Batchers/Sequencer. Because `SEAL_RECORD_MAGIC` (`b"rpl-seal-record/v1\n"`) starts with `SEAL_RECORD_PREFIX` (`b"rpl-seal-record/"`), no `SUBMIT_TOKEN` holder can inject a replay, prefix variant, token-swapped copy, or broken-framing copy carrying a stolen kind-3 note to manufacture a `SealAlarm`. Entry bundles preserve exact raw entry bytes (authenticated by `record_hash`), and a genesis-like entry at index 0 cannot forge a kind-3 signature because kind-3 binds `genesis_pin = record_hash(leaf_0)` and `size > 0 && size <= leaf_index` fails at index 0 anyway.
- **Signature separation & binding:** `SignatureKind::SealRecord` (code `3`) is distinct from `Checkpoint` (`1`) and `ReceiptBatch` (`2`) inside the signed message `M`, and binds `ctx_prefix`, `origin`, `genesis_pin`, `alg`, and `key_id` (`crates/rpl-tlog/src/composite.rs:150-163`, `witness.rs:244-254, 341-352`). Cross-kind, cross-key, and cross-genesis replays are rejected as `MissingLogSignature` without alarming.
- **Validity rules against SPEC §7.2:** `SealRequest::check_for_append`, `SealRecord::verify`, and `SealScanner::judge` enforce `BootstrapPhase::TimestampAuthority`, origin equality, `LogBinding` match, `0 < size(S) ≤ i`, O27 consistency (`verify_extends` with `proof.len() <= MAX_PROOF_LEN`), token count `≤ |P_tsa_list|`, pairwise-distinct token hashes matching the signed note, and `≥ P_k_tsa` distinct authorities via `rpl_tsa::attestations` (first valid token per authority by name, ignoring invalid tokens and repeat authorities on verification, while refusing invalid tokens and repeated authorities before appending). Structurally sound records with `< P_k_tsa` valid authorities are `Ignored(InsufficientAuthorities)` without alarming or advancing `floor`, while every structural defect or non-increasing/duplicate size under a verified kind-3 signature raises `SealAlarm` (and checks monotonicity before `attest`, so an honest sequencer's floor guarantees zero false alarms even if tokens later stop verifying).
- **Parsing strictness & size budget:** `parse_decimal` rejects leading zeros, signs, whitespace, `\r`, and `u64` overflow; `parse_b64_32` enforces exact 44-byte canonical padded standard base64 via decode+re-encode; `Lines` rejects `\r\n` separators and caps `n ∈ 1..=64` and each token length `∈ 1..=65_535` using `split_at_checked` (no length-sum overflow); `SealRecord::from_bytes` enforces `parsed.to_bytes() == note`, exactly one signature line, `note_n == header_n`, and `MAX_SEAL_RECORD_LEN = 65_535` (no two encodings of one record). The six-authority worst-case size budget (`54 413` bytes with code-1 key, 128-byte origin, 20-digit size) is exact and checked before signing.
- **Worker floor ordering, DO storage, batcher bypass, dedup cache, and root check:**
  - `POST /seal` routes directly to the single Sequencer Durable Object (`frontend.rs:294-300`), bypassing sharded Batcher DOs and never touching the KV dedup cache, so multiple frontend Worker isolates serialize through one DO.
  - `Sealer::seal_exclusive` (`crates/rpl-log-worker/src/seal.rs:249-337`) verifies everything, signs in memory, awaits `storage.put("rpl_seal_floor", size.to_string())` (DO write-confirmation + output gates ensure no R2 upload or response escapes before the floor is durable), and only then calls `appender.append`. A crash between `put_floor` and sequencing drops the in-memory pool and leaves the floor raised (safe: skips a size, never duplicates); a failed `put_floor` returns `503` without ever exposing the signed record or appending.
  - `current_head` opens R2 `"checkpoint"` under `policy` (verifying the log's kind-1 signature), and `log_consistency` computes `TileSet::root_at(head, sealed.size)` (authenticating every read hash tile, full or partial, against `head.root` via `TileHashReader`) and verifies `consistency_proof(sealed, head)` before `check_for_append`.
- **`scan_tiles` completeness and `MissingTile` handling:** `SealScanner::scan_tiles` reads and Merkle-verifies every entry `0..head.size` via `TileSet::entries` and aborts with `Err(ScanError::Tile(TileError::MissingTile(_)))` on any missing entry bundle or hash tile, never returning a partial scan.
- **`receipt_status` on counted seals:** `SealAttestedCheckpoint::attested_checkpoint()` returns `S` (not `M`), so entries in `[size(S), size(M))` are not treated as sealed by `S`. `checkpoint_time` computes the lower-middle median `t_{⌊(m−1)/2⌋}` over the `≥ 3` counted authorities' `genTime`s and `receipt_status` checks `T_ckpt − 1 s > merge_deadline + skew_ms` (matching D54 and O23), never falling back to the local clock.
- **Auth:** `SEAL_TOKEN` is separate from `SUBMIT_TOKEN`, compared over SHA-256 digests with `subtle::ConstantTimeEq` (hiding token content and length), wrapped in `Zeroizing`, rejects missing/multiple `Authorization` headers, fails closed when unset or empty, and runs before reading the body (`frontend.rs:121-139, 225-234, 271-280`). `SUBMIT_TOKEN` holders cannot reach `/seal`.
- **TEST-ONLY material isolation:** `tests/fixtures/tsa/*.pk8` and `tests/common/tsa.rs` are never compiled into any production library or wasm Worker (`rpl-tlog` keeps `der`/`p384`/`x509-cert` in `[dev-dependencies]`; `rpl-log-worker` gates `mod test_only_tsa` with `#[cfg(test)]` and puts those crates under `cfg(not(target_arch = "wasm32")).dev-dependencies`; `rpl-ops genesis` has no `--test-only-tsa-dir` flag; `rpl-ops dev-setup --test-only-tsa-dir` is opt-in, reads only `*.cer` hashes, names authorities `test-only-tsa-*`, and prints a warning; `genesis.dev.bin` is untouched).

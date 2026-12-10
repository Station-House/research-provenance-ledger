# Confirmation: `rpl-tlog` v0.3.0 after fix round (`d197ae4`)

## Verdict

**Approve for tagging v0.3.0 (0 blockers, 0 majors, 0 unresolved findings, 1 minor doc nit).**

All accepted review findings (**M1–M4**, **m2–m7**) and the orchestrator's rulings on **m1** and **m6** are resolved cleanly in commit `d197ae4`. No functional or security regressions were found in the decoding bounds, duplicate rejection, phase rules, overdue rule, or 64-hash proof cap. All v0.2.x stable APIs and `WitnessPolicy::from_parts`'s signature are unchanged, and all offline test, Clippy, and `wasm32-unknown-unknown` build checks pass.

---

## Verification summary

- **Offline commands run:**
  - `cargo test --offline --all-features` — passed (`rpl-sig`: 12 unit + 20 integration + 3 proptest + 1 doctest; `rpl-tlog`: 1 merkle vector + 19 model runs + 9 tiles + 20 v0.2.0 + 28 v0.3.0).
  - `cargo clippy --offline --all-targets --all-features -- -D warnings` — passed with 0 warnings.
  - `cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog` — passed.
- **Stable v0.2.x APIs (`git diff main..d197ae4`):**
  - `checkpoint.rs`, `client.rs`, `tiles.rs`, `memlog.rs`, and `mirror.rs` are untouched.
  - `api.rs` and `time.rs` contain doc-only edits (`ADD_ENTRY_PATH`, `MAX_ENTRY_LEN`, and `time::committed_before` are unchanged).
  - `lib.rs` preserves every v0.2.x re-export alongside additive v0.3.0 re-exports.
- **`WitnessPolicy::from_parts` (`git diff 9c871fa..d197ae4`):**
  - Signature at `crates/rpl-tlog/src/witness.rs:202-210` is byte-for-byte unchanged (`(binding: LogBinding, log_keys: &[rpl_sig::PublicKey], witnesses: &[GenesisWitness], k: u16, timestamp_authorities: &[TimestampAuthority], k_tsa: u16, bootstrap: BootstrapPhase) -> Result<Self, WitnessError>`).
- **Test vectors:** `crates/rpl-tlog/tests/vectors/composite-v1.txt` and `genesis-v1.txt` are untouched and pass (`composite_test_vectors`, `genesis_round_trip_and_accessors`).

---

## Resolved

### M1. Unchecked pre-allocation and late size check in `Genesis::from_bytes` — **Resolved**

- **Location:** `crates/rpl-tlog/src/genesis.rs:424-430, 497-505, 508-509, 518-519, 535-536`; test at `crates/rpl-tlog/tests/v0_3_0.rs:1513-1535` (`genesis_decoding_bounds_allocation_and_size`).
- **Verification:** `from_bytes` checks the format byte first (preserving `GenesisError::UnsupportedFormat` on oversized wrong-format inputs), then immediately rejects `bytes.len() > MAX_ENTRY_LEN` with `GenesisError::InvalidPolicy("the genesis doesn't fit in one log entry")` before any allocation. Each list pre-allocation is capped by `r.rest.len() / MIN_*_WIRE` using exact minimum wire element sizes (`MIN_LOG_KEY_WIRE = 2628`, `MIN_WITNESS_WIRE = 1320`, `MIN_TSA_WIRE = 34`).

### M2. `receipt_status` cross-binding isolation — **Resolved**

- **Location:** `crates/rpl-tlog/src/witness.rs:421, 443, 471-473` (`CosignedCheckpoint::binding`); `crates/rpl-tlog/src/receipt.rs:358, 398, 427-429` (`Receipt::binding`), `525-527` (`receipt_status`); test at `crates/rpl-tlog/tests/v0_3_0.rs:1602-1654` (`receipt_status_compares_the_whole_binding`).
- **Verification:** Both `CosignedCheckpoint` and `Receipt` store the full `LogBinding` (`ctx_prefix`, `key_id_domain`, `origin`, `genesis_pin`) and expose `binding(&self) -> &LogBinding` while keeping `genesis_pin(&self) -> &Hash`. `receipt_status` checks `receipt.binding != *cp.binding() || receipt.origin() != head.origin` and returns `ReceiptStatus::Pending` for any cross-tenant checkpoint (whether it would otherwise return `Included` or `Overdue`).

### M3. `#[non_exhaustive]` on extensible v0.3.0 enums — **Resolved**

- **Location:** `crates/rpl-tlog/src/composite.rs:141` (`SignatureKind`), `162` (`CompositeError`); `crates/rpl-tlog/src/genesis.rs:96` (`WitnessAlg`), `173` (`BootstrapPhase`, also marked), `221` (`GenesisError`); `crates/rpl-tlog/src/witness.rs:51` (`WitnessError`); `crates/rpl-tlog/src/receipt.rs:62` (`ReceiptError`).
- **Verification:** All 7 extensible v0.3.0 enums carry `#[non_exhaustive]`. `ReceiptStatus` (`crates/rpl-tlog/src/receipt.rs:480`) intentionally remains exhaustive, and v0.2.x enums are untouched.

### M4. Duplicate witness public keys and TSA certificate hashes — **Resolved**

- **Location:** `crates/rpl-tlog/src/genesis.rs:305, 316-319` (`witness_keys: BTreeSet<&[u8]>`), `333, 343-345` (`tsa_certs: BTreeSet<[u8; 32]>`); shared by `Genesis::new`/`from_bytes` (`genesis.rs:284`) and `WitnessPolicy::from_parts` (`witness.rs:211`); test at `crates/rpl-tlog/tests/v0_3_0.rs:1538-1560` (`duplicate_witness_keys_and_tsa_certificates_are_rejected`).
- **Verification:** Both duplicate witness public key bytes across distinct names and duplicate TSA certificate hashes across distinct names are rejected with `InvalidPolicy` in both genesis validation and `WitnessPolicy::from_parts`.

### m1. `ctx` construction (declined per ruling; documented + `/` boundary checks) — **Resolved per ruling**

- **Location:** `crates/rpl-tlog/src/composite.rs:21, 23, 54-63, 295-302, 310-312, 318-322`; `crates/rpl-tlog/src/genesis.rs:55-58, 258-264, 275-277`; test at `crates/rpl-tlog/tests/v0_3_0.rs:1577-1599`.
- **Verification:** The agreed `ctx = ctx_prefix ‖ origin ‖ genesis_pin` construction and existing vectors are preserved. Module and `LogBinding::new` docs explain the requirement that tenants choose mutually prefix-free `ctx_prefix` values and note leaf-0 pin and `key_id_domain` separation. `LogBinding::new` enforces `ctx_prefix.last() == Some(&b'/')` (which also rejects empty prefixes) and `!origin.starts_with('/')`; `genesis::valid_origin` also rejects origins starting with `/`.

### m2. Control characters in witness names and `parse_vkey` — **Resolved**

- **Location:** `crates/rpl-tlog/src/genesis.rs:254-256` (`valid_key_name` rejects `char::is_control`), `307` (witness validation); `crates/rpl-tlog/src/composite.rs:318` (`LogBinding::new`), `451-453` (`parse_vkey`); test at `crates/rpl-tlog/tests/v0_3_0.rs:1563-1576`.
- **Verification:** Witness names, binding origins, and `parse_vkey` key names all share `genesis::valid_key_name`, rejecting ASCII and Unicode control characters (`\x00`–`\x1f`, `\x7f`, C1).

### m3. `BootstrapPhase::TimestampAuthority` witness restriction — **Resolved**

- **Location:** `crates/rpl-tlog/src/genesis.rs:68-70, 360-362`; `crates/rpl-tlog/src/witness.rs:193`; tests at `crates/rpl-tlog/tests/v0_3_0.rs:1408-1413, 1478-1493`.
- **Verification:** `validate_policy` rejects `BootstrapPhase::TimestampAuthority` when `n != 0` (which, together with `k <= n` and `n > 0 => 2k > n`, enforces `n == 0 && k == 0` in phase 1, matching SPEC §7.4).

### m4. Avoidable allocations and redundant log-key verifications — **Resolved**

- **Location:** `crates/rpl-tlog/src/receipt.rs:155-157, 161-178` (`ReceiptBatch::from_text`); `crates/rpl-tlog/src/witness.rs:353-355, 371, 379-387` (`WitnessPolicy::open`); tests at `crates/rpl-tlog/tests/v0_3_0.rs:1288-1311, 1657-1687` (`oversized_notes_are_refused_early`).
- **Verification:**
  1. `ReceiptBatch::from_text` rejects `text.len() > MAX_BODY_LEN` up front, reads exactly 7 lines lazily via `body.split('\n')` with `lines.next().is_some()` check (zero allocation for extra lines), and checks `root.len() == 44` before base64 decoding.
  2. `WitnessPolicy::open` rejects `note.text().len() > MAX_BODY_LEN` as `WitnessError::MalformedCheckpoint` before calling `CheckpointText::from_bytes` or verifying any signature.
  3. `WitnessPolicy::open` tracks `verified_log_keys: BTreeSet<VerifierKey>` and skips subsequent lines for an already-verified `(name, id)` while still tolerating invalid lines preceding a valid one (poisoning cannot block verification).

### m5. API ergonomics and parity for `from_parts` / second-tenant callers — **Resolved**

- **Location:** `crates/rpl-tlog/src/witness.rs:99-100, 260-261, 274-282` (`timestamp_authorities()`, `k_tsa()`); `crates/rpl-tlog/src/composite.rs:196-201, 216-217, 384-386, 535-540` (`LogBinding::is_entry_zero_of`, `CompositeNoteVerifier::from_vkey` origin check + `CompositeError::NameMismatch`, `key_id` precondition doc); `crates/rpl-tlog/src/lib.rs:83` (`Note`, `NoteError`, `NoteSignature` re-exports); test at `crates/rpl-tlog/tests/v0_3_0.rs:1690-1732` (`from_parts_parity_helpers`).
- **Verification:** All five sub-items are implemented and tested.

### m6. Overdue rule judged on earliest attestation — **Resolved per ruling**

- **Location:** `crates/rpl-tlog/src/witness.rs:518-527` (`CosignedCheckpoint::earliest_cosign_time`); `crates/rpl-tlog/src/receipt.rs:494-523, 543-552` (`receipt_status`); tests at `crates/rpl-tlog/tests/v0_2_0.rs:810-871, 873-931` (`m4b_overdue_reads_the_earliest_attestation`).
- **Verification:** `CosignedCheckpoint::earliest_cosign_time()` returns `self.cosign_times.values().copied().min()`. `receipt_status` adds `skew_ms: u64` and computes `bound = u128::from(receipt.merge_deadline()) + u128::from(skew_ms)`, checking `u128::from(t.saturating_sub(1000)) > bound` for witnessed checkpoints and `u128::from(now) > bound` for unwitnessed ones.

### m7. 64-hash inclusion proof cap before copying — **Resolved**

- **Location:** `crates/rpl-tlog/src/genesis.rs:267` (`MAX_PROOF_LEN = 64`), `642-647` (`is_leaf_zero`, shared by `Genesis::is_entry_zero_of` and `LogBinding::is_entry_zero_of`); `crates/rpl-tlog/src/receipt.rs:390-393` (`Receipt::open`), `530-532` (`receipt_status`); tests at `crates/rpl-tlog/tests/v0_3_0.rs:1644-1652, 1705-1706`.
- **Verification:** All four inclusion-proof verification sites reject `proof.len() > 64` before `proof.to_vec()`.

---

## Not resolved

None.

---

## Regression check

- **Decoding bounds:** Checked `Genesis::from_bytes` on empty inputs (`Truncated`), wrong-format oversized inputs (`UnsupportedFormat`), format-1 inputs > 65,535 bytes (`InvalidPolicy`), exact 65,535-byte boundary (`>` not `>=`), and crafted `n_log`/`n_wit`/`n_tsa = 65535` counts on short buffers (`r.rest.len() / MIN_*_WIRE == 0`, no division by zero). Also checked `MIN_LOG_KEY_WIRE = 2628` against `rpl_sig` public key lengths (2624 for codes 1 and 3, 2640 for code 2). Even if an invalid genesis packs 0-byte TSA names (33 B each vs `MIN_TSA_WIRE = 34`), the 65,535 B entry cap bounds total decoded items to ≤ 1,985 (~215 KB worst case) before `validate_policy` rejects them.
- **Duplicate rejection:** `witness_keys` (`BTreeSet<&[u8]>`) and `tsa_certs` (`BTreeSet<[u8; 32]>`) run inside `validate_policy`, covering `Genesis::new`, `Genesis::from_bytes`, and `WitnessPolicy::from_parts`. No duplicate key bytes can satisfy two witness slots even across different names or algorithms.
- **Phase rules:** Checked all `(bootstrap, n, k, m, k_tsa)` combinations in `validate_policy` (`genesis.rs:324-368`). Because `k <= n` and `n > 0 => 2k > n` guarantee `n == 0 <=> k == 0` (with `2 * k <= 131_070`, overflow-free on 32-bit `wasm32`) and `m == 0 => k_tsa == 0` / `m > 0 => 3 <= k_tsa <= m` guarantee `m == 0 <=> k_tsa == 0`:
  - `TimestampAuthority`: requires `m >= 3`, `3 <= k_tsa <= m`, `n == 0`, `k == 0`.
  - `Witnessed`: requires `n >= 1`, `k >= 1`, `2k > n` (optional valid TSA list).
  - `Unattested`: banned in `Genesis::validate` (`genesis.rs:279-283`); in `from_parts`, requires `n == 0, k == 0, m == 0, k_tsa == 0`.
- **Overdue rule:** Checked arithmetic across the entire `u64` domain. Because `bound: u128 = u128::from(merge_deadline) + u128::from(skew_ms) >= 0`:
  - When `t >= 1000`, `u128::from(t.saturating_sub(1000)) > bound` is exact `(t - 1000) > merge_deadline + skew_ms` with no overflow (`2 * u64::MAX < u128::MAX`).
  - When `t < 1000`, mathematical `t - 1000 < 0 <= bound` is always false, and `t.saturating_sub(1000) == 0 <= bound` is likewise always false.
  - Under `< k` compromised witnesses, at least one cosigner is honest, so `earliest_cosign_time()` is bounded above by an honest witness's timestamp; a colluding witness stamping a far-future time (or emitting duplicate lines) cannot raise `earliest_cosign_time()`.
- **64-hash proof cap:** An RFC 6962 inclusion proof for any `u64` tree size (`1..=2^64 - 1`) has at most `ceil(log2(2^64 - 1)) = 64` sibling hashes, so `proof.len() <= 64` accepts every valid `u64` proof and rejects oversized slices before allocating.

---

## New findings

### n1 (minor doc nit, non-blocking). `receipt_status` doc comment overstates the result of an oversized inclusion proof

- **Location:** `crates/rpl-tlog/src/receipt.rs:513-515`.
- **Observation:** The doc comment states *"A checkpoint of another log (any other [`LogBinding`]: prefix, key-ID domain, origin or pin) always yields [`ReceiptStatus::Pending`], as does an inclusion proof longer than 64 hashes."* In the implementation (`receipt.rs:528-552`), an inclusion proof longer than 64 hashes sets `included = false` and falls through to the deadline check — yielding `Pending` before the deadline and `Overdue` past it. The code's behavior is the right security behavior (an attacker supplying a 65-hash proof cannot suppress `Overdue`), so only the doc phrasing should be tightened when convenient (e.g., *"an inclusion proof longer than 64 hashes is rejected as invalid"*).
- **Other small follow-up notes (cosmetic):** `BootstrapPhase::TimestampAuthority`'s variant doc (`crates/rpl-tlog/src/genesis.rs:176-177`) doesn't mention `no witnesses (k = 0)` alongside the module and `from_parts` docs; and `bootstrap_phase_rules_from_parts` (`crates/rpl-tlog/tests/v0_3_0.rs:1417-1426`) removed `parts(&witnesses, 2, &tsas, 3, Tsa)` from `ok` without adding it to `bad` (already covered through shared `validate_policy` in `bootstrap_phase_rules_genesis`).

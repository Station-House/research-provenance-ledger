# Review: `rpl-tlog` v0.3.0 (`rust/tlog-api-v0.3`)

## Verdict

**Request changes before tagging v0.3.0 (0 blockers, 4 majors, 7 minors).**

The core cryptographic construction, C2SP signed-note embedding, `subtree/v1` witness handling, Ed25519 exclusion, per-batch receipt Merkle tree, and backwards compatibility of the v0.2.x stable APIs (`ClientState`, `Checkpoint`, `ConsistencyProofs`, `tiles`, `time`, `memlog`) are solid. All test suites, strict Clippy checks, and the `wasm32-unknown-unknown` build pass, and all three test vectors in `crates/rpl-tlog/tests/vectors/composite-v1.txt` (all six ML-DSA-87 / SLH-DSA halves) and `genesis-v1.txt` were independently verified against the documented byte layouts and OpenSSL 4.1.1.

Four major issues should be fixed before tagging v0.3.0 and letting the consensus engine pin it: untrusted allocation amplification in `Genesis::from_bytes` (**M1**), incomplete cross-binding isolation in `receipt_status` (**M2**), missing `#[non_exhaustive]` on extensible v0.3.0 enums (**M3**), and duplicate witness public keys / TSA certificate hashes bypassing quorum distinctness (**M4**).

---

## Verification summary

- **Commands run:**
  - `cargo test --offline --all-features` — passed (`rpl-sig`: 12 unit + 20 integration + 3 proptest + 1 doctest; `rpl-tlog`: 1 merkle vector + 19 model runs + 9 tiles + 19 v0.2.0 + 22 v0.3.0).
  - `cargo clippy --offline --all-targets --all-features -- -D warnings` — passed with 0 warnings.
  - `cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog` — passed.
- **Independent vector check:** Verified all 3 vectors in `crates/rpl-tlog/tests/vectors/composite-v1.txt` (`key_id`, `ctx`, `M`, `note_identifier`, `note_key_id`, `vkey`, `signed_note_base64`, SHA-256 digests) and `crates/rpl-tlog/tests/vectors/genesis-v1.txt` (binary layout and `record_hash` pin) in Python, and cross-verified all 6 ML-DSA-87 and SLH-DSA signature halves with OpenSSL 4.1.1 (`openssl pkeyutl -verify -rawin -pkeyopt hexcontext-string:...`).
- **Stable v0.2.x API check:** `git diff main..origin/rust/tlog-api-v0.3` confirms `checkpoint.rs`, `client.rs`, `tiles.rs`, `memlog.rs`, and `mirror.rs` are untouched, and `time.rs` / `api.rs` have doc-only edits.
- **Checklist highlights:**
  1. **Encoding soundness:** `M`, `key_id` (given no `0x00` in `domain`), and the `0xff` signed-note embedding are strictly unambiguous. Signatures cannot cross kinds, `genesis_pin`, origins, key-ID domains, algorithm codes, or between the RPL and consensus-engine prefixes. (See **m1** for arbitrary third-tenant `ctx_prefix` overlap and **m2** for control characters in `parse_vkey`.)
  2. **Genesis:** Format-1 encoding is canonical and re-encode-checked; `pin()` is `record_hash(bytes) = SHA-256(0x00 || bytes)`; `is_entry_zero_of` verifies leaf 0 inclusion; `3 <= k_tsa <= m`, `k >= 1`, `2k > n`, and `Unattested`-only-in-`from_parts` are enforced. (See **M1**, **M4**, **m2**, **m3**.)
  3. **`WitnessPolicy::open`:** Requires at least one valid kind-1 composite log signature and `k` distinct `subtree/v1` witnesses by name. Ed25519 log signatures and `cosignature/v1` lines are fully ignored (even under a forced 32-bit `note_key_id` collision, exact length checks reject them into `invalid_signers` without affecting valid lines, counts, or time). Corrupted lines, unknown keys, and `secs * 1000` timestamp overflows are handled without panics. (See **m4**.)
  4. **Receipts:** `rpl-receipt-batch/v1` text parsing is strict; `BatchTree` builds an independent RFC 6962 tree directly over leaf hashes; `Receipt::open` verifies kind-2 log signature, index range, and inclusion proof; `check_terms` avoids overflow with `u128` and `abs_diff`. (See **M2**, **m4**, **m6**, **m7**.)
  5. **API:** `LogBinding` and `WitnessPolicy::from_parts` cover the second tenant's core signing/verifying needs, and stable APIs kept their signatures. (See **M3**, **m5**.)
  6. **Panics and DoS:** No panics found on untrusted inputs in `rpl-tlog` or the vendored Azul paths it invokes. Allocation-amplification DoS found in `Genesis::from_bytes` (**M1**) and smaller allocation/work issues in note/receipt parsing (**m4**, **m7**).

---

## Blockers

None.

---

## Majors

### M1. Unchecked pre-allocation and late size check in `Genesis::from_bytes` (memory-amplification DoS)

- **Location:** `crates/rpl-tlog/src/genesis.rs:462-509` (specifically lines `469-470`, `478-479`, `494-495`, and the late `MAX_ENTRY_LEN` check at line `391`).
- **Scenario:** `Genesis::from_bytes` parses untrusted genesis bytes without first rejecting `bytes.len() > MAX_ENTRY_LEN` (65,535 bytes) and immediately calls `Vec::with_capacity(usize::from(n))` using attacker-controlled `u16` counts:
  1. A **7-byte** crafted input `[0x01, 0x01, b'a', 0x00, 0x00, 0xff, 0xff]` triggers `Vec::with_capacity(65_535)` for `Vec<GenesisWitness>` (~3.5 MiB on 64-bit, ~1.8 MiB on `wasm32` — a ~500,000× allocation amplification) before failing on the next byte with `GenesisError::Truncated`. Similarly, 5 bytes allocate ~2.0 MiB for `log_keys` and 11 bytes allocate ~3.5 MiB for `timestamp_authorities`.
  2. A multi-megabyte untrusted slice (e.g. 100 MiB of valid-length keys) is fully decoded into `GenesisParams` and re-encoded in `encode()` (~200 MiB allocated) before `out.len() > MAX_ENTRY_LEN` finally rejects it at line `391`.
  In a memory-constrained Cloudflare Worker or `wasm32` verifier, this causes OOM/abort on untrusted input.
- **Fix:**
  1. In `Genesis::from_bytes`, after checking the format byte (so wrong-format buffers still report `UnsupportedFormat`), reject `bytes.len() > MAX_ENTRY_LEN` immediately with `GenesisError::InvalidPolicy("the genesis doesn't fit in one log entry")` (or `Malformed` if preferred; keep consistent with `Genesis::new`).
  2. Cap each pre-allocation by the minimum wire size of one element:
     - `log_keys`: `usize::from(n_log).min(r.rest.len() / 2628)` (2-byte alg + 2-byte len + 2624-byte min pk)
     - `witnesses`: `usize::from(n_wit).min(r.rest.len() / 1320)` (1-byte len + 1-byte name + 6-byte header + 1312-byte min pk)
     - `timestamp_authorities`: `usize::from(n_tsa).min(r.rest.len() / 34)` (1-byte len + 1-byte name + 32-byte hash)

### M2. `receipt_status` cross-binding check ignores `ctx_prefix` and `key_id_domain`

- **Location:** `crates/rpl-tlog/src/receipt.rs:338-345, 374-381, 472-481`; `crates/rpl-tlog/src/witness.rs:388-400, 409-418`.
- **Scenario:** `CosignedCheckpoint` and `Receipt` store only `genesis_pin: Hash` (plus `origin`), discarding the rest of the `LogBinding` (`ctx_prefix` and `key_id_domain`). `receipt_status` (`receipt.rs:479`) checks only:
  ```rust
  if receipt.origin() != head.origin || receipt.genesis_pin != *cp.genesis_pin() {
      return ReceiptStatus::Pending;
  }
  ```
  Consider a multi-tenant verifier handling both RPL and the consensus engine where two tenants happen to share `(origin, genesis_pin)` and rely on `ctx_prefix` / `key_id_domain` to separate their logs (the exact setup tested in `tests/v0_3_0.rs:1256`, `bindings_separate_signature_spaces`). Passing a `Receipt` opened under Tenant A's `WitnessPolicy` alongside a `CosignedCheckpoint` opened under Tenant B's `WitnessPolicy` bypasses line `479` and can return `ReceiptStatus::Overdue` (spurious fault attribution) or `ReceiptStatus::Included` instead of `ReceiptStatus::Pending`.
- **Fix:** Store `binding: LogBinding` on both `CosignedCheckpoint` and `Receipt`, expose `binding(&self) -> &LogBinding` (keeping `genesis_pin(&self) -> &Hash` intact, e.g., by storing `Hash` inside `LogBinding` or retaining the `genesis_pin: Hash` field), and change `receipt_status` line `479` to `if receipt.binding != *cp.binding() { return ReceiptStatus::Pending; }`. Add a cross-tenant `receipt_status` test to `tests/v0_3_0.rs`.

### M3. New v0.3.0 enums lack `#[non_exhaustive]`, risking a forced breaking change for pinned dependents

- **Location:** `crates/rpl-tlog/src/composite.rs:135` (`SignatureKind`), `composite.rs:155` (`CompositeError`); `crates/rpl-tlog/src/genesis.rs:93` (`WitnessAlg`), `genesis.rs:216` (`GenesisError`); `crates/rpl-tlog/src/witness.rs:52` (`WitnessError`); `crates/rpl-tlog/src/receipt.rs:62` (`ReceiptError`).
- **Scenario:** `CHANGELOG.md` and `lib.rs` explicitly note that RFC 3161 TSA verification, `ParamChange` records, and composite witness cosignatures are planned next, and a consensus engine will pin `rpl-tlog` v0.3.0. None of these six enums carry `#[non_exhaustive]` (unlike `rpl_sig::Error`, which does). If the consensus engine exhaustively matches on any of them, adding a new `SignatureKind`, a new `WitnessAlg`, or new TSA / `ParamChange` error variants in v0.3.x will break downstream compilation and force a breaking v0.4.0 bump.
- **Fix:** Add `#[non_exhaustive]` to `SignatureKind`, `CompositeError`, `WitnessAlg`, `GenesisError`, `WitnessError`, and `ReceiptError` before tagging v0.3.0. (`ReceiptStatus` is a closed 3-way verdict and can remain exhaustive.)

### M4. Policy validation permits duplicate witness public keys and duplicate TSA certificate hashes

- **Location:** `crates/rpl-tlog/src/genesis.rs:291-324` (`validate_policy`).
- **Scenario:** `validate_policy` rejects duplicate `log_keys` bytes (`genesis.rs:281-286`), but only checks name uniqueness for `witnesses` (`291-305`) and `timestamp_authorities` (`314-324`)—it never checks that witness public keys or TSA `cert_hash` values are distinct.
  1. A genesis (or `WitnessPolicy::from_parts`) listing `n = 3, k = 2` witnesses `w0.example`, `w1.example`, `w2.example` where `w0` and `w1` carry the **same** ML-DSA-44 public key passes validation. The holder of that single secret key can produce valid `subtree/v1` cosignatures under both `"w0.example"` and `"w1.example"` and satisfy `k = 2` alone, silently collapsing a 2-of-3 quorum into a 1-of-2 quorum.
  2. Likewise, listing the same `cert_hash` under two TSA names passes `3 <= k_tsa <= m` while letting a single authority satisfy two slots.
- **Fix:** In `validate_policy`, reject duplicate `w.key.as_slice()` across `p.witnesses` (using a `BTreeSet<&[u8]>`, mirroring `log_keys`) and reject duplicate `tsa.cert_hash` across `p.timestamp_authorities` (using a `BTreeSet<[u8; 32]>`).

---

## Minors

### m1. `ctx = ctx_prefix ‖ origin ‖ genesis_pin` is not delimiter-separated between `ctx_prefix` and `origin` across arbitrary tenants

- **Location:** `crates/rpl-tlog/src/composite.rs:47, 54-56, 246-252, 280-307` (agreed construction).
- **Scenario:** Within one tenant (`ctx_prefix` fixed, `genesis_pin` fixed 32 bytes), `origin` is uniquely determined. Between RPL (`"stationhouse/rpl/1/"`) and the consensus engine (`"stationhouse/engine-tlog/1/"`), the prefixes are mutually prefix-free (they diverge at byte 13) and their `key_id_domain`s also differ, so no cross-tenant collision can happen between the two logs. However, because `origin` may contain `/` and no delimiter forbidden in `origin` (such as `0x00` or `+`) separates `ctx_prefix` from `origin`, a hypothetical third tenant choosing `ctx_prefix = "stationhouse/rpl/"` with `origin = "1/example.org/log"` would produce the exact same `ctx` as RPL with `origin = "example.org/log"` (and would collide completely if it also reused `key_id_domain`).
- **Fix:** Changing `ctx` requires coordination with the consensus engine; if the agreed construction is kept as-is, document explicitly on `LogBinding::new` that distinct tenants must choose mutually prefix-free `ctx_prefix` values.

### m2. Non-whitespace control characters are accepted in witness names and `parse_vkey`

- **Location:** `crates/rpl-tlog/src/genesis.rs:245-247` (`valid_key_name`); `crates/rpl-tlog/src/composite.rs:418` (`parse_vkey`).
- **Scenario:** `signed_note::KeyName::new` rejects whitespace and `+`, but permits non-whitespace ASCII control bytes (`0x00..=0x08`, `0x0e..=0x1f`, `0x7f`) and Unicode C1 controls. `LogBinding::new` (`composite.rs:295`) and `valid_tsa_name` (`genesis.rs:257`) explicitly reject `char::is_control`, whereas `valid_key_name` and `parse_vkey` do not. A genesis containing a witness named `"w0\x01.example"` passes `Genesis::new` and `WitnessPolicy::from_genesis`, yet `Note::from_bytes` (`signed_note`) rejects every note containing a byte `< 0x20` other than `'\n'`, making that witness permanently unable to produce a parseable cosignature.
- **Fix:** Reject `name.chars().any(char::is_control)` in both `genesis::valid_key_name` and `composite::parse_vkey`.

### m3. `BootstrapPhase::TimestampAuthority` permits non-empty witnesses (`k >= 1`), blurring phase-1 semantics

- **Location:** `crates/rpl-tlog/src/genesis.rs:334-343`; `crates/rpl-tlog/src/witness.rs:378-383`.
- **Scenario:** `SPEC.md` §7.4 defines phase 1 as "the timestamp-authority phase (§7.2), with no witnesses" and moves to witnessed operation via a cutover `ParamChange`. Currently `validate_policy` allows `BootstrapPhase::TimestampAuthority` together with `witnesses` non-empty (which by `2k > n` forces `k >= 1`). Because `WitnessPolicy::open` unconditionally enforces `cosign_times.len() >= self.k`, a phase-1 genesis that pre-populates `witnesses` will reject TSA-only checkpoints immediately.
- **Fix:** Either require `k == 0` (hence `witnesses.is_empty()`) when `bootstrap == BootstrapPhase::TimestampAuthority` to match SPEC §7.4, or document explicitly that `WitnessPolicy::open` enforces `k` in every phase when `witnesses` is non-empty.

### m4. Avoidable allocations and redundant verifications on crafted notes in `ReceiptBatch::from_text` and `WitnessPolicy::open`

- **Location:** `crates/rpl-tlog/src/receipt.rs:154`; `crates/rpl-tlog/src/witness.rs:331-374`.
- **Scenario:**
  1. `ReceiptBatch::from_text` calls `body.split('\n').collect::<Vec<&str>>()`. On a 1 MB untrusted note whose body is ~999,900 `'\n'` bytes (`Note::from_bytes` allows up to 1 MB and permits `'\n'`), this allocates ~16 MiB for `Vec<&str>` before checking `lines.len() == 7`.
  2. In `WitnessPolicy::open`, an attacker can send a 1 MB checkpoint note with ~500,000 short extension lines. `CheckpointText::from_bytes` allocates ~20–30 MiB of `String`s and `open` runs witness ML-DSA-44 verifications across all witness lines before rejecting—even though any `note.text().len() > composite::MAX_BODY_LEN` (65,535 bytes) can never carry a valid composite log signature (`M` uses `u16be(len(body))`).
  3. In `WitnessPolicy::open` (`witness.rs:348-356`), a 1 MB note can include up to 60 signature lines for the same listed log key `(name, id)`; every line is verified even after that `(name, id)` has already verified once (potentially burning ~35–41 ms in `wasm32` if lines carry a valid ML-DSA-87 half).
- **Fix:**
  1. Parse `ReceiptBatch::from_text` lazily with an iterator (pulling 7 lines and checking `next().is_none()`), allocating nothing.
  2. In `WitnessPolicy::open`, reject `note.text().len() > composite::MAX_BODY_LEN` before parsing extensions and verifying witnesses, and skip re-verifying a listed log key `(name, id)` once it has already verified on that note (note: keep tolerating invalid lines *before* a valid one so poisoning cannot block a valid signature).

### m5. API ergonomics and parity gaps for `from_parts` / second-tenant callers

- **Location:** `crates/rpl-tlog/src/witness.rs:96-106, 198-264`; `crates/rpl-tlog/src/genesis.rs:595-599`; `crates/rpl-tlog/src/composite.rs:203, 492-499, 674`; `crates/rpl-tlog/src/lib.rs:83`.
- **Scenario:**
  1. `WitnessPolicy::from_parts` validates `timestamp_authorities` and `k_tsa`, then discards them instead of storing them with accessors (`timestamp_authorities()`, `k_tsa()`).
  2. A second tenant skipping `Genesis` (using `LogBinding` + `WitnessPolicy::from_parts`) has no `is_entry_zero_of` helper on `LogBinding` or `WitnessPolicy`.
  3. `CompositeNoteVerifier::from_vkey(vkey, kind, &binding)` (`composite.rs:492-499`) does not verify that `vkey`'s key name matches `binding.origin()`, allowing a verifier whose note name disagrees with the origin bound in `ctx`.
  4. `composite::key_id(domain, key)` (`composite.rs:203`) does not document that `domain` must be non-empty and contain no `0x00` byte (enforced only in `LogBinding::new`).
  5. `LogSigner::sign_line` (`composite.rs:674`) returns `signed_note::NoteSignature` and error enums wrap `signed_note::NoteError`, but `lib.rs:83` does not re-export `NoteSignature` or `NoteError`, forcing dependents that call `sign_line` or match on `Note` errors to add a direct git dependency on Azul at the same commit.
- **Fix:** Store `timestamp_authorities` and `k_tsa` on `WitnessPolicy` with accessors; add `is_entry_zero_of` to `LogBinding` (and/or `WitnessPolicy`); check `name.as_str() == binding.origin()` (or document why not) in `CompositeNoteVerifier::from_vkey`; document the no-`0x00` precondition on `composite::key_id`; re-export `NoteSignature` and `NoteError` (or `signed_note`) from `lib.rs`.

### m6. `receipt_status` compares `merge_deadline` against `latest_cosign_time()` (`T_late`) rather than median `T_ckpt`

- **Location:** `crates/rpl-tlog/src/receipt.rs:465-470, 496-504`.
- **Scenario:** Per SPEC §7.2 / D47, `T_late` is safe for O3's lower bound (`committed_before`), while every other deadline (including `merge_deadline` attribution) uses the median `T_ckpt`. Because `receipt_status` checks `cp.latest_cosign_time() > receipt.merge_deadline()`, a single compromised witness among `k` cosigners can stamp an old checkpoint (attested by `k - 1` honest witnesses before `merge_deadline`) with a far-future timestamp and cause `receipt_status` to falsely report `ReceiptStatus::Overdue` against an honest sequencer. While `CHANGELOG.md` notes median `T_ckpt` is not yet implemented, the doc comment on `receipt_status` (`receipt.rs:465-467`) currently claims `latest_cosign_time()` prevents false alarms against older checkpoints without noting the single-compromised-witness caveat.
- **Fix:** Note this residual explicitly in `receipt_status`'s doc comment for v0.3.0, and switch `receipt_status` to median `T_ckpt` when O23 lands.

### m7. Unbounded `proof.to_vec()` copy before length check in inclusion-proof helpers

- **Location:** `crates/rpl-tlog/src/receipt.rs:371, 485`; `crates/rpl-tlog/src/genesis.rs:598`.
- **Scenario:** An RFC 6962 inclusion proof for any `u64` tree size has at most 64 hashes. `Receipt::open`, `receipt_status`, and `Genesis::is_entry_zero_of` call `proof.to_vec()` before `verify_inclusion_proof`, copying an arbitrarily large untrusted `&[Hash]` slice before rejecting it on iteration 65.
- **Fix:** Return `Err(ReceiptError::InvalidProof)` / `false` when `proof.len() > 64` before calling `to_vec()`.

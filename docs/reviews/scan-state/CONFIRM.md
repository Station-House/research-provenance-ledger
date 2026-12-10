# Confirm: scan-state fixes (`rust/scan-state`, `c1fae1d`)

**Verdict: Approve**

Every finding from `review/REVIEW.md` (M1, m1–m4, n1–n4) is resolved cleanly, decision (a) is implemented soundly, the PR #20 (`tile-auth`) merge preserves `PublishError::TileRead` across every new tile-reading path, and the consensus engine's `rpl-tlog` surface remains intact.

---

## Verification of checklist

### 1. Findings (M1, m1–m4, n1–n4) and decision (a)

- **M1 & decision (a) — resolved:** `seal_once_with_state` no longer saves state on error at the end of `run.run()`. Instead, `Run::mirrored_scan` (`crates/rpl-publisher/src/seal.rs:448-455`) persists state strictly for checkpoints the mirror holds and only after they pass an alarm-free scan:
  - at the mirror's head `H` inside `scan_through` (`seal.rs:544-562`), only after `scan_to(h.size)`, `no_alarms(&scan)`, and `latest_seal` all succeed (with an empty mirror, nothing is saved until a checkpoint is mirrored);
  - at `S` in step 4 (`seal.rs:685-689`), only *after* `publish(..., &s, ...)` succeeds;
  - at `M` in step 8 (`seal.rs:762-764`), only *after* `publish(..., &m, ...)` succeeds.
  Nothing is ever saved for an unmirrored checkpoint or after an error or alarm: a `Tokens` (`Transient`), `SealRefused` (`Refused`), `ScanAlarms` (in `H..S` or step 7 `M`), or `Mirror` failure at step 8 leaves the store at clean, mirrored `H` (or empty if the mirror is empty). `seal_once` without a store (`NoScanState`) splits `0..H` and `H..S` across two `scan_tiles_to` calls on the same `SealScanner` and `TileSet`, which is equivalent to a single scan of `0..S` with no extra bundle fetches.
- **m1 — resolved:** `SealScanner::export` (`crates/rpl-tlog/src/seal.rs:1901-1911`, used by both `state` and `state_at`) rejects `ctx_prefix`, `key_id_domain`, or `origin` exceeding `MAX_BINDING_FIELD_LEN` (255) with `SealError::UnencodableScanState`, guaranteeing every exported state round-trips without touching `LogBinding::new`.
- **m2 — resolved:** Added `WitnessPolicy::policy_digest()` (`crates/rpl-tlog/src/witness.rs:360-398`), encoded on line 3 of `rpl-seal-scan-state/v1`, checked in `SealScanner::resume` (`SealError::ScanStatePolicyMismatch`), and discarded with a full scan in `rpl-publisher`'s `load_state` (`crates/rpl-publisher/src/seal.rs:361-363`).
- **m3 — resolved:** `write_atomically` (`crates/rpl-publisher/src/file_state.rs:83-99`) opens `&tmp` with `create_new(true)` before the cleanup closure, so `AlreadyExists` never deletes a pre-existing file.
- **m4 — resolved:** All previously identified test gaps are covered across `file_state.rs` (6 unit tests), `crates/rpl-publisher/tests/scan_state.rs` (18 tests), and `crates/rpl-tlog/tests/v0_5_0.rs` (36 tests).
- **n1–n4 — resolved:**
  - n1: `record_cp.size != size` short-circuits in `Run::latest_seal` (`crates/rpl-publisher/src/seal.rs:623`).
  - n2: `origin.len() > MAX_BINDING_FIELD_LEN` checked before `LogBinding::new` (`crates/rpl-tlog/src/scan_state.rs:215`).
  - n3: `first_seal_including` uses `BTreeMap::range((Bound::Excluded(index), Bound::Unbounded)).next()` (`crates/rpl-tlog/src/seal.rs:1819`).
  - n4: `crates/rpl-tsa/src/lib.rs:86` updated to `v0.1.1`, and `crates/rpl-publisher/README.md:107` updated to distinguish the four required traits plus optional `ScanStateStore`.

### 2. Soundness of the new methods and behaviours

- **`scan_tiles_to` and `state_at` (`crates/rpl-tlog/src/seal.rs:1934-1957`, `:2082-2113`):** Sound.
  - `state_at(earlier, consistency)` checks `alarms.is_empty()`, `self.next == earlier.size`, and `extends(earlier, &self.head, consistency)` (which requires `earlier.origin == self.head.origin`, `earlier.size <= self.head.size`, empty proof when `earlier.size == 0` or `earlier.size == self.head.size`, `len <= MAX_PROOF_LEN`, and `verify_extends`).
  - Because `self.next == earlier.size`, no record at index `>= earlier.size` (between `H` and `S`) has been observed.
  - Because `S` provably extends `H`, entries `0..earlier.size` read from `S`'s tiles are identical to `H`'s entries, and for every seal record at index `i < earlier.size`, `judge` checks `0 < size <= i < earlier.size` before calling `tiles.root_at(&S, size)`, which produces the exact same root as `H`'s tree (O27).
  - In `scan_tiles_to`, advancing `self.next = index + 1` per entry is safe because `judge`'s only fallible step is `log_root(size)?` (`seal.rs:1647`), which runs before any mutation of `self.alarms`, `self.floor`, `self.counted_at`, or `self.counted`.
- **`WitnessPolicy::policy_digest()` (`crates/rpl-tlog/src/witness.rs:360-398`):** Sound and complete. Uses a domain-separated, length-prefixed, injective SHA-256 encoding (`"rpl-witness-policy-digest/v1\n"`) covering `binding` (`ctx_prefix`, `key_id_domain`, `origin`, `genesis_pin`), `bootstrap` (exhaustive `match`), all `log_keys` (algorithm code + raw public key bytes in canonical `BTreeMap` order), `witness_verifiers` (name + key ID) and `k`, all `timestamp_authorities` (name + every 32-byte pin in order), and `k_tsa`. Every verdict-relevant field of `WitnessPolicy` is covered.
- **Discarding a saved state above `H` (`crates/rpl-publisher/src/seal.rs:364-375`):** Sound. Discarding forces a full scan from leaf 0, which is maximally strict. Under decision (a), the publisher never saves a head above `H`, and step 2 (`prove_extends(H, S)`) already catches any log rollback or fork against `H` as `ErrorClass::Safety`.

### 3. PR #20 (`tile-auth`) merge

Verified `3e9dd42` and every tile read in `crates/rpl-publisher/src/`:
- `LogClient::prove_extends` (`log.rs:209-213`), `scan_rounds` (`log.rs:289`), `scan_to` (`log.rs:333`), `entries` (`log.rs:357`), `Run::latest_seal` (`seal.rs:611`, `:635`, `:644-648`), and `verify_sealed` (`seal.rs:833`, `:868`) all route tile-read failures through `tile_error` and use `TileSet::prove_consistency` instead of `consistency_proof`.
- A tampered tile or malformed bundle on any resumed or re-verification path returns `PublishError::TileRead` (`ErrorClass::Transient`), never `PublishError::ScanStateFork`, never a silent discard, and never a `SealAlarm`.

### 4. API and consensus engine surface

Verified via `git diff --stat origin/main...HEAD` and `cargo check -p rpl-tlog --no-default-features`:
- `crates/rpl-tlog/src/tiles.rs` (`TileSet`, `TileError`), `crates/rpl-tlog/src/client.rs` (`ClientState`), `crates/rpl-sig/`, and `pub use rpl_sig;` in `crates/rpl-tlog/src/lib.rs` are untouched relative to `origin/main`.
- `crates/rpl-tlog/src/witness.rs` (`WitnessPolicy`) changes strictly by the additive `pub fn policy_digest(&self) -> Hash`.
- `cargo check -p rpl-tlog --no-default-features` succeeds cleanly.

### 5. Tests

Ran locally and all passed:
- `crates/rpl-publisher` `file_state::tests`: 6 passed.
- `crates/rpl-publisher` `tests/scan_state.rs`: 18 passed.
- `crates/rpl-publisher` `tests/tile_auth.rs`: 6 passed.
- `crates/rpl-tlog` `tests/v0_5_0.rs` (all 35 non-random tests including all 11 new tests): 35 passed.

---

## Remaining findings

None blocking. Two minor non-blocking notes for awareness (not requiring another round):
- **Cosmetic log-event timing (`crates/rpl-publisher/src/seal.rs:553-558`):** `ScanStateEvent::Resumed { from, to: s_cp.size }` is emitted at `H` before `scan_to(s_cp.size)` runs; if `h.size < s_cp.size` and `scan_to(s_cp.size)` then fails (`Http`/`TileRead`/`ScanAlarms`), stderr has already logged `read entries {from}..{s_cp.size}` even though `h.size..s_cp.size` did not finish.
- **Optional test coverage (`crates/rpl-publisher/tests/scan_state.rs:700-747`):** `a_tampered_tile_on_the_resumed_path_is_a_read_fault_not_a_fork` exercises tampered tiles in `prove_extends(saved, S)` and `entry_bundles(from..S)`, where a new seal lands in `from..S`. Tampering a tile fetched solely during `latest_seal`'s `reverify_counted` (when `from == H == S` and `scan.counted()` is empty) is verified by code inspection to also return `TileRead`, and could optionally be added to that test later.

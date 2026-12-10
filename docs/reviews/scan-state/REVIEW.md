# Review: persisted seal-scanner state (`rust/scan-state`, `9b3fae5`)

**Verdict: Request changes**

The `rpl-tlog` core (`SealScanState`, `rpl-seal-scan-state/v1`, `SealScanner::state` / `resume` / `scan_tiles_from` / `reverify_counted`) is clean, well-reasoned, and well-tested. There are no blockers in the equivalence argument, encoding, or alarm handling, and the consensus engine's `rpl-tlog` surface is completely untouched.

One **major** bug in `rpl-publisher` needs fixing before merge: `seal_once_with_state` currently saves scan state after non-Safety errors (`Transient`, `Refused`, `Mirror`), including saving `state_m` for an unmirrored `M` when `Mirror::publish` fails. Alongside the planned fix round for Decision (a), several minor issues and test gaps below should also be addressed.

---

## Findings

### Blocker

None.

### Major

#### M1. `seal_once_with_state` saves state after non-Safety errors, including unmirrored `M` on `Mirror` failure
- **Where:** `crates/rpl-publisher/src/seal.rs:297-314`, `crates/rpl-publisher/src/seal.rs:531`, `crates/rpl-publisher/src/seal.rs:613-616`
- **Issue:**
  1. At `seal.rs:297-300`, the save guard is:
     ```rust
     if result
         .as_ref()
         .err()
         .is_none_or(|e| e.class() != ErrorClass::Safety)
         && let Some(state) = &run.state
     ```
     This suppresses saving only on `ErrorClass::Safety`, so `seal_once_with_state` **still persists `run.state`** when the run returns `Err(e)` of class `Transient` (`Http`, `LogStatus`, `Tokens`, `NotCovered`, `FloorNotPassed`), `Refused` (`SealRefused`, `NudgeRefused`), or `Mirror` (`PublishError::Mirror`).
  2. At `seal.rs:613`, `self.state = Some(state_m)` is assigned **before** step 8's `publish(self.mirror, self.head.as_ref(), &m, &proof_h_m).await?;` (`seal.rs:616`). If `publish` fails with `PublishError::Mirror` (for example, a held mirror lock, transient storage error, or refused update), the run returns an error and still writes `state_m` to the store for a checkpoint `M` the mirror never accepted. Similarly, `self.state = Some(state_s.clone())` at `seal.rs:531` runs before step 4's catch-up `publish` (`:540`) and steps 6–7, so any `Transient`/`Refused`/`Mirror` error there still writes `state_s`.
- **Concrete fix:**
  - Gate final persistence on `result.is_ok()` (or, under Decision (a), persist only for checkpoints the mirror actually holds and never after any error or alarm; specifically, never assign `state_m` as persistable state until *after* `publish(..., &m, ...)` succeeds at `seal.rs:616`).
  - Update the corresponding doc comments (`crates/rpl-publisher/src/seal.rs:246-248`, `crates/rpl-publisher/src/scan_state.rs:28-31`, `crates/rpl-publisher/README.md:45-47`) to match.
  - Add unit tests in `crates/rpl-publisher/tests/scan_state.rs` verifying nothing is saved on `Tokens` (`Transient`), `SealRefused` (`Refused`), and `Mirror` (on step 8 after `verify_sealed` succeeds).

### Minor

#### m1. `SealScanState` does not round-trip a `LogBinding` with `key_id_domain.len() > 255`
- **Where:** `crates/rpl-tlog/src/scan_state.rs:78-80`, `crates/rpl-tlog/src/scan_state.rs:190-195`, `crates/rpl-tlog/src/seal.rs:1857-1876` (vs `crates/rpl-tlog/src/composite.rs:308-337`)
- **Issue:** `LogBinding::new` caps `ctx_prefix.len() + origin.len() + 32 <= 255` (so `ctx_prefix` is at most 222 bytes), but places **no** length bound on `key_id_domain`. `SealScanState::from_bytes` rejects any `key_id_domain` longer than `MAX_BINDING_FIELD_LEN` (255), while `SealScanner::state()` and `SealScanState::to_bytes()` do not enforce that limit. For a non-RPL tenant using `WitnessPolicy::from_parts` with a `key_id_domain` > 255 bytes, `SealScanState::from_bytes(&scanner.state()?.to_bytes())` fails with `MalformedScanState("key-ID domain")`.
- **Concrete fix:** Check `self.policy.binding().key_id_domain().len() > MAX_BINDING_FIELD_LEN` in `SealScanner::state()` (returning `Err(SealError::MalformedScanState("key-ID domain"))` or a documented error) so every exported `SealScanState` is guaranteed to round-trip through `to_bytes`/`from_bytes` without modifying `LogBinding::new` (which is part of the untouched engine surface).

#### m2. `SealScanState` binds `LogBinding` and crate versions, not `WitnessPolicy` parameters (`from_parts` / local pin distrust)
- **Where:** `crates/rpl-tlog/src/scan_state.rs:101-107`, `crates/rpl-tlog/src/seal.rs:1894-1906`
- **Issue:** For `WitnessPolicy::from_genesis`, `genesis_pin` cryptographically commits to `log_keys`, `timestamp_authorities`, `k_tsa`, and `bootstrap`, so `(binding, verifier)` uniquely determines the policy today. However, `WitnessPolicy::from_parts` is public, and both `SPEC.md §7.2` and `crates/rpl-tlog/src/seal.rs:56-57` anticipate distrusting a compromised TSA pin retroactively. If a caller builds a modified `WitnessPolicy` with the same `LogBinding` and crate versions (e.g., removing a compromised pin, changing `k_tsa`, or changing `log_keys`), `SealScanner::resume` accepts the old state, reusing `floor` and `counted_at` reached under the previous policy even though a full scan under the new policy would give different verdicts.
- **Concrete fix:** Either document explicitly on `SealScanState` and `SealScanner::resume` that resumption assumes the same `WitnessPolicy` parameters for a given `LogBinding` (and add a policy hash before local pin removal or `ParamChange` ships), or include a canonical SHA-256 hash of `(log_keys, timestamp_authorities, k_tsa)` in `rpl-seal-scan-state/v1` now while the format is still unreleased.

#### m3. `FileScanState::save_now` removes `&tmp` even if `create_new` failed with `AlreadyExists`
- **Where:** `crates/rpl-publisher/src/file_state.rs:77-87`
- **Issue:** If `OpenOptions::new().write(true).create_new(true).open(&tmp)` fails with `AlreadyExists` (e.g., a leftover temp file from a previous run with a reused PID), the `if let Err(e) = written` branch calls `fs::remove_file(&tmp)`, deleting the pre-existing file that `create_new(true)` explicitly refused to touch.
- **Concrete fix:** Open `&tmp` *before* entering the cleanup closure so `fs::remove_file(&tmp)` only runs when this invocation actually created `&tmp`:
  ```rust
  let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
  let written = (|| {
      f.write_all(state)?;
      f.sync_all()?;
      drop(f);
      fs::rename(&tmp, &self.path)
  })();
  ```

#### m4. Missing test coverage for `FileScanState` and several resume/error paths
- **Where:** `crates/rpl-publisher/src/file_state.rs`, `crates/rpl-publisher/tests/scan_state.rs`, `crates/rpl-tlog/tests/v0_5_0.rs`
- **Issue:**
  - `FileScanState` has **no** unit tests in `cargo test` (only exercised in the ignored `wrangler dev` e2e): missing tests for missing file (`Ok(None)`), save + load round-trip, atomic overwrite leaving no `.tmp.*` files behind, oversized file (`> MAX_STATE_FILE_LEN`), nonexistent parent directory, and path with no filename.
  - `crates/rpl-publisher/tests/scan_state.rs` does not test: (1) non-Safety errors not saving state (M1); (2) `SealOutcome::CaughtUp` from a resumed state; (3) floor recovery (`recover` + nudge) with saved state; (4) an alarm raised during step 7 (`verify_sealed` on `M`) after a clean step 3 scan of `S` (verifying `state_s` is not saved).
  - `crates/rpl-tlog/tests/v0_5_0.rs` does not test: (1) multi-hop chained resumes (`0 -> N1 -> N2 -> M`); (2) `SealScanner::resume` rejecting non-TSA phase (`NotTimestampAuthorityPhase`), mismatched `mirrored` binding (`BindingMismatch`), differing `ctx_prefix`/`key_id_domain` (`ScanStateMismatch("log")`), or a non-empty consistency proof when `old.size == new.size` or `old.size == 0`; (3) `reverify_counted` returning `InsufficientAuthorities` (error, never alarm) when a stricter policy no longer accepts a previously counted record; (4) `state()` returning `ScanIncomplete` on a partially-observed resumed scanner and `ScanAlarmed` taking precedence over `ScanIncomplete`.
- **Concrete fix:** Add unit tests in `crates/rpl-publisher/src/file_state.rs` (or a new `tests/file_state.rs` gated on `native`) and expand `tests/scan_state.rs` and `tests/v0_5_0.rs` for the cases above.

### Nit

#### n1. Short-circuit `record_cp.size != size` in `Run::latest_seal` before fetching proofs
- **Where:** `crates/rpl-publisher/src/seal.rs:477-479`
- **Issue:** If a tampered state points `leaf` at a valid seal record for a different size than `latest_counted()` claims, `latest_seal` currently fetches inclusion and consistency tiles before `reverify_counted` rejects it with `NotCounted`.
- **Concrete fix:** Add `|| record_cp.size != size` to the guard at `seal.rs:477`.

#### n2. Cap `origin.len()` before calling `LogBinding::new` in `SealScanState::from_bytes`
- **Where:** `crates/rpl-tlog/src/scan_state.rs:192-195`
- **Issue:** `LogBinding::new` calls `valid_key_name(origin)` (which allocates `origin.to_owned()`) before checking `ctx_prefix.len() + origin.len() + 32 <= 255`. On a large malformed input with a huge line 5, `from_bytes` performs an avoidable `O(input.len())` transient allocation.
- **Concrete fix:** Reject `origin.len() > MAX_BINDING_FIELD_LEN` (zero-allocation slice check) before calling `LogBinding::new`.

#### n3. `SealScanner::first_seal_including` can use `BTreeMap::range` for `O(log n)` lookup
- **Where:** `crates/rpl-tlog/src/seal.rs:1794-1798`
- **Issue:** `.iter().find(|(size, _)| index < **size)` scans `counted_at` linearly.
- **Concrete fix:** Use `self.counted_at.range((std::ops::Bound::Excluded(index), std::ops::Bound::Unbounded)).next()`.

#### n4. Minor doc staleness
- **Where:** `crates/rpl-tsa/src/lib.rs:86`, `crates/rpl-publisher/README.md:105`
- **Issue:** `rpl-tsa/src/lib.rs:86` still reads `**Status: v0.1.0.**` (crate is `0.1.1`); `rpl-publisher/README.md:105` says "implement the four traits" while the table above now has five rows (including optional `ScanStateStore`).
- **Concrete fix:** Update to `v0.1.1` and "the four required traits (plus optionally `ScanStateStore`)".

---

## Checklist assessment

1. **Equivalence and soundness:** Sound for `WitnessPolicy::from_genesis` (see m2 for `from_parts`). `observe` and `judge` read only `policy`, `head` (roots at `size <= leaf_index`, invariant across consistent extensions by O27), `next`, `floor`, and `counted_at`; alarmed and ignored entries mutate neither `floor` nor `counted_at`; `state()` refuses incomplete or alarmed scans. `resume` authenticates the new head via `trusted_head` (TSA phase + `mirrored.binding() == policy.binding()`), checks `state.binding == *policy.binding()`, checks `state.verifier == scan_state_verifier()`, and checks `consistency.len() <= MAX_PROOF_LEN && verify_extends(&state.head, &head, consistency)`. `scan_tiles_from` delegates to `scan_rest`, which reads `tiles.entries(&head, start..head.size)` (authenticated leaf-by-leaf against `head.root` in ascending order with exact count) and judges each seal record with `tiles.root_at(&head, size)` (with `0 < size <= index < head.size` checked first). An empty saved head (`size == 0`) resumes with `next = 0` and still runs `check_genesis` on leaf 0.
2. **Encoding:** Strict and canonical. `SCAN_STATE_MAGIC`, printable ASCII `verifier` (no leading/trailing spaces, `<= 128`), canonical padded base64 for `ctx_prefix` / `key_id_domain` / `genesis_pin` / `head_root` (checked by decode + re-encode byte equality), `LogBinding::new` validation, `size == 0 => root == EMPTY_HASH`, unsigned decimal without leading zeros, `n <= lines.rest.len() / 4` cap checked before allocation (`BTreeMap::new()` allocates incrementally anyway), single-space split on counted lines, `1 <= size <= leaf < head.size`, strictly increasing sizes and leaf indices, `floor == last_size (or 0)`, and rejection of any trailing bytes. No integer overflow issues found (checked `u64` / `usize` conversions for both 64-bit and `wasm32`). Minor round-trip gap for `key_id_domain.len() > 255` noted in m1.
3. **Alarms:** Solid. `SealScanState` has `pub(crate)` fields and is constructed only in `SealScanner::state()` and `SealScanState::from_bytes()`. `SealScanner::state()` checks `!self.alarms.is_empty()` first and returns `SealError::ScanAlarmed` on every path (full or resumed, complete or incomplete). Every `SealAlarm` variant raised on entries `>= saved.size` produces identical fields (including `DuplicateSize::counted_at` and `NonIncreasing::floor`) to a full scan.
4. **Publisher:**
   - *Fork/rollback stops as Safety:* Verified. `scan_s` maps `Rollback` and `Inconsistent` from `prove_extends(state.head(), s_cp)` and `ResumeInconsistent` from `scan_from` to `PublishError::ScanStateFork` (`ErrorClass::Safety`, exit 4), never falling back to a full scan.
   - *Undecodable/foreign state falls back to full scan:* Verified (`load_state`: missing, I/O error, >64 MiB, `from_bytes` error, wrong binding, wrong verifier all emit `Discarded` and run a full scan).
   - *Never saved after alarm or error:* **Fails on non-Safety errors** — see **M1** (`seal.rs:297-300`, `:531`, `:613-616`). Alarms (`ScanAlarms`) and other `Safety` stops do not save.
   - *Atomic save:* `FileScanState::save_now` writes a uniquely named sibling temp file with `create_new(true)`, calls `sync_all()`, renames over the target, and syncs the parent directory. Clean except for m3 (`AlreadyExists` cleanup) and missing unit tests (m4).
   - *`check-mirror` full scan:* Verified (`check_mirror` takes no store, always calls `log.scan`, and CLI rejects `check-mirror --state`).
   - *`reverify_counted` for latest seal summary:* Verified. Used in `Run::latest_seal` when `latest_counted()` predates the resume; entry and proofs are authenticated against `s_cp`, any re-verification failure (including `InconsistentRoot` from `consistency_proof`) discards the state and falls back to a full scan before step 4/5.
   - *Skip rule:* Verified. Uses `floor = latest.map_or(0, |c| c.checkpoint.size)` and checks `floor..s_cp.size` (fetching any bundles below `saved.head.size` if `floor < saved.head.size`) for `!is_reserved_entry`.
5. **API & consensus engine surface:**
   - `rpl-tlog` 0.5.0 is justified: changing `seal_for` and `first_seal_including` from `Option` to `Result<Option<_>, SealError>` is the right way to refuse silently returning `None` for pre-resume seals, and SemVer requires 0.5.0. `rpl-publisher` 0.2.0 is justified because `rpl-tlog` types appear in `PublishError`. `rpl-tsa` 0.1.1 is additive.
   - Confirmed untouched: `crates/rpl-tlog/src/{tiles,client,witness}.rs`, `crates/rpl-sig/`, and `pub use rpl_sig;` in `crates/rpl-tlog/src/lib.rs`. `cargo check -p rpl-tlog --no-default-features` passes cleanly.
6. **Tests:** The `rpl-tlog/tests/v0_5_0.rs` equivalence and encoding tests are thorough (24 passed locally, including every split of a clean log and three seeded random logs); `rpl-publisher/tests/scan_state.rs` (9 passed locally) compares stateful vs stateless runs step-by-step and checks tile-fetch bounds. Gaps are listed in **M1** and **m4**.
7. **Spec (Builder Report §5):** The report's items 1–6 are accurate, with three additions/refinements:
   - **Missed second sentence in `SPEC.md §7.2` (line 180):** Besides the first D59 sentence ("`S` is a seal exactly when its record counts"), a second sentence later in the same bullet also says: *"`A record that is valid but doesn't count gives no times` (D59): relying parties find the counted record by scanning **every** entry contiguously from index 0..."* — update or cross-reference that sentence too.
   - **Missed `SPEC.md §22` row D59 (line 640):** Clause `(4)` states *"found by a contiguous, authenticated scan from index 0 (the genesis)"* — add a cross-reference to the new D-row (or note resumption there).
   - **Header versioning & new D-row:** Follow `SPEC.md`'s existing convention of prepending a new **v0.3.7** summary paragraph rather than mutating the historical v0.3.6 line (line 5), and include orchestrator decisions (a) and (b) in the new D-row (publisher persists state only for checkpoints the mirror holds; no MAC on state; periodic full-scan audit).

---

## Comments on orchestrator decisions (a)–(d)

- **(a) Save state only for checkpoints the mirror holds:** Good call — it eliminates the stale-`GET /checkpoint` false `ScanStateFork` cleanly because the saved head can never exceed `H`. One subtle detail for the fix round: when resuming to `H` and saving at `H` before continuing to `S`/`M`, make sure that (1) if scanning `H` raises an alarm or errors, nothing is saved; (2) `H`'s tiles/scan are only saved if `H` is actually verified clean (and consider whether saving at `H` mid-run vs deferring until `S` is also verified alarm-free is preferred — saving at `H` before `fetch_tokens` avoids rescanning `0..H` on transient TSA failures, and if `H` itself is clean, an alarm in `H..S` will still fire on the next run; just ensure `state_m` is never saved until *after* `Mirror::publish(M)` succeeds, and nothing is saved on error). Also note that when `H == S` (idle run), resuming to `H` and saving is a single scan with no extra work; when `H < S` (new unsealed entries), the run scans `saved -> H` (save at `H`), then in memory `H -> S` (step 3) and `S -> M` (step 7, save at `M` after step 8).
- **(b) No MAC on state:** Consistent with the threat model (`check-mirror` + periodic forced full rescan in the Worker PR are the right audit boundary without introducing key-management complexity).
- **(c) Verifier-version binding stays:** Sound and low-cost (one full scan per `rpl-tlog`/`rpl-tsa` version bump; avoids hand-maintained rule-version mistakes). See m2 if local pin removal or `ParamChange` is added later.
- **(d) `seal_once` resuming `M` from the in-memory scan of `S`:** Verified equivalent. `state_s` comes from a complete, alarm-free scan of `S` from leaf 0 (when `NoScanState` is used), `verify_sealed` proves `S -> M` from `M`'s tiles via `prove_extends` before calling `scan_from(state_s, m, &sealed_to_m, tiles)`, and `index >= size(S)` guarantees the new seal record (if counted) is in `scan_m.counted()`. The shared `TileSet` cannot conflate partial tiles of `S` and `M` because partial tile paths carry `.p/<W>` and every tile read is verified against `M`'s root.

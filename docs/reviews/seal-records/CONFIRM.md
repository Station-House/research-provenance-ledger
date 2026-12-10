# Confirmation: seal records (D57, A′) and `POST /seal` (`1e9e9e9..73addf9`)

**Verdict: Confirm.**

Reviewed `git diff 1e9e9e9..73addf9` (three commits: `cc76258`, `09be4f5`, `73addf9`) by static reading (`cargo` is unavailable in this sandbox). Every finding from `review/REVIEW.md` (B1, M1, m1–m5, n1–n2) is cleanly resolved, no checks were weakened, and no new defects were found.

---

## Per-finding status

| Finding | Status | Verification |
|---|---|---|
| **B1** (`SealScanner::observe` skips checks on non-seal entries & allows gaps) | **Resolved** | `crates/rpl-tlog/src/seal.rs:1415-1468` now enforces exact contiguous `leaf_index == self.next` starting at `0` (`SealError::OutOfOrder { leaf_index, expected }`), calls `check_covered(&self.head, leaf_index, &record_hash(entry), inclusion)?` **before** inspecting `SEAL_RECORD_MAGIC` or leaf 0, checks `check_genesis` at leaf `0`, leaves all scanner state untouched on any `Err`, and exposes `observed()`. Regression tests in `crates/rpl-tlog/tests/v0_4_1.rs:1512-1699` cover substituted non-seal entries with bad/empty/truncated/other-entry proofs, indices at and past `size(M)`, skipped leaf 0, gaps, starting at a later duplicate, and wrong leaf 0. |
| **M1** (`SealGate` releases on cancellation while a seal record remains in Azul's pool) | **Resolved** | `crates/rpl-log-worker/src/seal.rs:151-203, 388-412` adds a `pooled: Rc<Cell<bool>>` latch (`PoolHold`) set immediately after `floor.put_floor(sealed.size).await?` with no intervening `.await`. The append runs in a `.boxed_local().shared()` future detached via `wasm_bindgen_futures::spawn_local` (`crates/rpl-log-worker/src/sequencer_do.rs:192-232`) that owns `PoolHold` and drops it only after `append.await` completes. `SealGate::try_enter` refuses with `409` while `pooled || busy`. Unit tests in `crates/rpl-log-worker/src/seal.rs:796-861` verify that a dropped request holds `409` across skipped rounds until `run_round()` + `drive()` completes, that a failed append releases the latch, and that subsequent seals count in order with zero alarms. |
| **m1** (`scan_tiles` / `observe` leaf-0 genesis check, SPEC §7.8) | **Resolved** | `check_genesis` (`crates/rpl-tlog/src/seal.rs:1058-1064`) verifies `record_hash(entry) == *policy.genesis_pin()` (`SealError::GenesisMismatch`) at leaf `0` in both `observe` (`:1436-1440`) and `scan_tiles` (`:1631-1632`), with `scan_tiles` iterating `.skip(1)` and setting `scanner.next = head.size`. Tested in `crates/rpl-tlog/tests/v0_4_1.rs:1650-1699`. |
| **m2** (`TileSet::root_at` accepts malformed empty checkpoint) | **Resolved** | `crates/rpl-tlog/src/tiles.rs:349-351` rejects `cp.size == 0 && cp.root != EMPTY_HASH` with `TileError::InconsistentRoot` before the `size == cp.size` fast path, matching `TileSet::consistency_proof` and O27. Tested in `crates/rpl-tlog/tests/v0_4_1.rs:2025-2038`. |
| **m3** (`VerifiedSealRecord` leaking token times) | **Resolved** | `crates/rpl-tlog/src/seal.rs:1093-1163` removes both `attestations()` and `times_by_authority()` from `VerifiedSealRecord`, replacing them with `authorities() -> Vec<&str>` (names only) and keeping `attestations()` / `times_by_authority()` exclusively on `SealAttestedCheckpoint` (`:1199-1211`). Updated across `v0_4_1.rs`, `e2e.rs`, and `CHANGELOG.md`. |
| **m4** (Missing boundary/adversarial tests) | **Resolved** | Added `root_at_edges` (tile edges `1/255/256/257`, `size == cp.size` with empty `TileSet`, full-tile `256`, malformed empty `cp`, tampered hash tiles, wrong checkpoint root), `noncanonical_base64_and_crlf_are_refused` (non-canonical trailing base64 bits verified with a lenient decoder + CRLF in request, record header, and note), and `o3_and_replacement_on_a_counted_seal` (`committed_before` boundaries and `receipt_status_with_leaf`) in `crates/rpl-tlog/tests/v0_4_1.rs:1983-2256`, plus `a_seal_of_the_whole_log`, `seals_in_a_multi_tile_log`, and `corrupted_tiles_and_forged_checkpoints_fail_closed` in `crates/rpl-log-worker/src/seal.rs:863-983`. |
| **m5** (Stale Worker README & `authorized` doc) | **Resolved** | `crates/rpl-log-worker/README.md:34-36, 109-113, 140, 301-306` accurately documents the pool latch and notes that `POST /seal` uses `rpl-tsa`/`rsa`/`p384`/`x509-cert`/`der` at runtime; `crates/rpl-log-worker/src/frontend.rs:118-119` updates `<SUBMIT_TOKEN>` to `<token>` (`SUBMIT_TOKEN` or `SEAL_TOKEN`). `crates/rpl-tlog/src/time.rs:14-18` also accurately cites the Lean O23 proof. |
| **n1** (`record_len` hashing/overflow & pre-allocation length check) | **Resolved** | `crates/rpl-tlog/src/seal.rs:520-607, 638-659, 815-832` computes `record_len`, `to_bytes`, and `from_parts` lengths analytically with `saturating_add`/`saturating_mul` (verified exact against wire encoding) and calls `too_large(len)?` before allocating. |
| **n2** (`rpl-ops` `test_only_tsas` visibility, `read_dir` errors, regular files) | **Resolved** | `crates/rpl-ops/src/main.rs:344-356` makes `test_only_tsas` private, propagates `read_dir` item errors, and rejects non-regular `*.cer` entries (regression test at `:679-683`). |

---

## Adversarial checks on the new code

1. **Detached task lifetime, leaks, and deadlock (`spawn_local` + `Shared` + `PoolHold`):**
   - **Errors inside the task:** Every `?` error path in `PoolAppender::append` (`sequencer_do.rs:199-219` — serialization, `Request::new_with_init`, `seq.fetch(req)`, non-`200` status, `resp.bytes()`, deserialization) returns `Err(String)` from `append.await`, after which `drop(hold)` (`seal.rs:396`) unconditionally runs and clears `gate.pooled = false` before `Shared` resolves. On `Ok(metadata)`, `drop(hold)` also runs *before* `task.await` returns to the request, so there is no post-`200` window where an immediate follow-up `/seal` hits a spurious `409`.
   - **Request cancellation & `Shared` interleaving:** No `.await` separates `floor.put_floor` (`seal.rs:382`) from `gate.hold_pool()` and `detach.detach(...)` (`:392-401`). Whether the HTTP request drops before `spawn_local`'s first poll, after its first poll, or concurrently with `alarm()`, `Shared` guarantees the inner future runs to completion via the detached clone and releases `PoolHold`.
   - **Panics & DO eviction:** The Worker compiles with `panic = abort`, so any panic inside `append` aborts the isolate; similarly, a Durable Object eviction destroys the isolate. In both cases, Azul's in-memory pool and `SealGate`'s in-memory `pooled` latch are lost together while `rpl_seal_floor` remains persisted in DO storage, so restart can neither deadlock `/seal` nor permit a duplicate/smaller size.
   - **`spawn_local` vs `state.wait_until`:** `GenericSequencer::new` consumes `worker::State`, so `SpawnLocal` uses `wasm_bindgen_futures::spawn_local` rather than `state.wait_until`. While the entry waits in Azul's pool after a cancelled `fetch()`, it awaits only Azul's in-memory `tokio::sync::watch::Receiver` (no JS network handle); `alarm()` wakes it in a fresh turn, and `Response::from_bytes` / `resp.bytes()` reads from an in-memory `Uint8Array`. If `workerd` were ever to evict the DO early (untracked by `waitUntil`) or reject a promise on an aborted `IoContext`, both outcomes fail safe (eviction resets pool + latch; a rejected promise returns `Err` from `append.await` and drops `PoolHold`). Only one detached task can exist at a time because `SealGate` blocks while `busy || pooled`, so tasks cannot accumulate or leak.
2. **Can any path still yield `SealAttestedCheckpoint` without a contiguous, authenticated scan?**
   - Checked every occurrence of `SealAttestedCheckpoint` in the workspace. Its inner `VerifiedSealRecord` field is private, it derives no `Deserialize`, and its sole constructor is `SealScanner::judge` (`crates/rpl-tlog/src/seal.rs:1557`), called only from `observe` and `scan_tiles`.
   - `observe` starts at `next = 0`, requires `leaf_index == self.next`, authenticates every leaf against `M` via `check_covered` before branching, requires `check_genesis` at leaf `0`, and mutates `self.next` (and `counted`/`alarms`) only after all fallible checks (including `log_root(size)?`) succeed.
   - `scan_tiles` authenticates every leaf `0..head.size` via `TileSet::entries`, checks `check_genesis` on leaf `0`, scans `1..head.size` in order, and discards the scanner on any `MissingTile` or `InconsistentRoot`.
   - `VerifiedSealRecord` no longer exposes `attestations()` or `times_by_authority()`, closing the indirect time-extraction path as well.
3. **Did any fix weaken a check?**
   - No. `check_covered`, `check_genesis`, `SealRecord::verify`, `SealScanner::judge`, `TileSet::root_at`, `SealRequest::check_for_append`, `Sealer::seal_exclusive`, and `rpl-ops` checks are all strictly at least as strong as before.

---

## New findings

None.

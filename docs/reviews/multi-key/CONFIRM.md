# Confirmation Review: Multi-Key Fixes & Merge (`rust/multi-key`, `08f7cfd`)

- **Reviewer:** Neon
- **Scope:** `git diff 84a598f..6968df5` (fixes + `rpl-ops resign-checkpoint` + runbook + stall/recovery e2e) and merge commit `08f7cfd` (merging `origin/main` `ba51516` / PR #21)
- **Verdict:** **Approve** (0 blockers, 0 majors, 0 minors, 3 tiny nits — ready to merge as-is)

All findings from `review/REVIEW.md` are cleanly resolved, `rpl-ops resign-checkpoint` is cryptographically sound and fail-closed, the runbook and error message fix my copy-order inversion from the first review, the e2e stall simulation is fair, the merge `08f7cfd` is clean, and `rpl-tlog` / `rpl-sig` have zero changes relative to `origin/main`.

Verified locally on `08f7cfd`:
- `cargo fmt --all --check`: pass
- `cargo test -p rpl-log-worker`: 62 passed
- `cargo test -p rpl-ops`: 20 passed
- `cargo clippy -p rpl-log-worker -p rpl-ops -p rpl-publisher --all-targets --all-features -- -D warnings`: pass

---

## 1. Check-by-Check Verification

### 1.1 Resolution of `review/REVIEW.md` Findings

- **Minor 1 (refuse non-code-1 log keys in `rpl-ops genesis` and `rpl-log-worker/build.rs`):** **Resolved.**
  - `crates/rpl-ops/src/main.rs:334-343` rejects `key.algorithm() != LOG_KEY_ALG` in `check_log_keys`, with unit test `a_genesis_with_a_log_key_not_of_code_1_is_refused` covering codes 2 and 3 both alone and as standby keys while verifying `rpl-tlog` still permits them.
  - `crates/rpl-log-worker/build.rs:76-84` asserts every key in `genesis.log_keys()` is code 1 (`MlDsa87SlhDsaSha2_128s`).
- **Minor 2 (document safe runbook + hard prohibitions in `crates/rpl-log-worker/README.md`):** **Resolved.**
  - `crates/rpl-log-worker/README.md:308-378` documents the exact manual procedure (`wrangler r2 object get`, backup, `rpl-ops resign-checkpoint`, `wrangler r2 object put` with Azul's metadata, reload verification) and both hard prohibitions.
- **Minor 3 (`signer.rs:384-387` outside-signer binding mismatch):** **Resolved.**
  - `signer.rs:414-420` (`outside_signer`) and `cleaner_do.rs:168-172` now construct the outside signer with `LogSigner::with_binding(LogBinding::rpl(origin, genesis.pin()), ...)` and assert `outside.genesis_pin() == t.genesis.pin()`.
- **Minor 4 (missing negative unit tests):** **Resolved.**
  - `signer.rs:460` (`a_genesis_keys_signature_of_another_kind_is_refused`): kind 2 and kind 3 alone and alongside B's valid kind-1 line.
  - `signer.rs:488` (`a_valid_copy_beside_a_tampered_one_is_refused`): valid copy beside outside-signed or root-modified copy, in both orders.
  - `signer.rs:521` (`another_name_with_a_genesis_key_id_is_ignored`): different key name carrying `t.a.key_id()`, alone and beside B in both orders.
  - `signer.rs:447-452`: `[a_line, bad_a]` and `[bad_a, a_line]` both tested.
  - `seal.rs:995` (`a_nudge_follows_a_failover`): `/seal/nudge` with an A-signed bucket checkpoint while active key is B, followed by a B-signed seal and clean scan.
- **Nits 1–3:** All **resolved** (`cleaner_do.rs:28-30` doc comment, `cleaner_do.rs:140` `origin: &str` param, `scripts/e2e.sh:87, 150` `cp -p`).

### 1.2 `rpl-ops resign-checkpoint` Safety (`crates/rpl-ops/src/resign.rs`)

- **Cannot sign any tree head not already genesis-signed.** `resign::resign` (`resign.rs:84-139`) first runs `WitnessPolicy::from_genesis(genesis)?.open(note)` (requiring a valid kind-1 genesis signature under `LogBinding::rpl(origin, pin)` and matching origin), checks `key.algorithm() == LOG_KEY_ALG` and membership in `genesis.log_keys()`, signs `opened.checkpoint()`, enforces byte-identical checkpoint text (`resigned.text() == input.text()`, rejecting extension lines or any text change), and defensively re-opens the output verifying a single signature line from the new key alone. `resign_checkpoint` (`main.rs:378-380`) writes `--out` only after all checks pass.
- **Not a signing oracle.** It is a local offline CLI taking `--key` from disk (zeroizing buffers in `read_key_file` and never echoing key bytes in errors), and even on untrusted `--checkpoint` input it refuses anything that does not already carry a valid kind-1 genesis signature with canonical 3-line checkpoint text.
- **Refusal in the witnessed phase (`resign.rs:19-21`):** Acceptable and fail-closed. Because `policy.open(note)` enforces `cosign_times.len() >= k`, an unattested bucket checkpoint is refused when `k >= 1`. That is right for the current timestamp-authority deployment (D48/D61), and by the time witness phase 2 ships, either upstream Azul option (c) will eliminate the stall altogether or `resign-checkpoint` can be extended intentionally.

### 1.3 Runbook & Copy-Order Fix (`crates/rpl-log-worker/README.md:308-378`, `signer.rs:204-209`)

- **Copy order verified — good catch by the fixer.** `SequencerCheckpoints::read` (`storage.rs:70-75`) puts DO storage at index `0` and the R2 bucket at index `1`, so after a crash in the first round under standby key `1`, copy 0 is signed by key `1` and copy 1 by key `0` (my step 1 in `REVIEW.md` had `(0 and 1)` backwards).
- `signer.rs:204-209` now explicitly states `copy 0 by genesis log key {j}, copy {n} by genesis log key {i} (the Sequencer's copy 0 is its Durable Object's, copy 1 the bucket's)`, matching `README.md:321-326`, the unit test at `signer.rs:603`, and the e2e `grep` at `scripts/e2e.sh:172`.
- **Completeness:** Steps 1–5 are accurate (including Azul's exact `Content-Type: text/plain; charset=utf-8` and `Cache-Control: no-store` metadata from `OPTS_CHECKPOINT`) and step 6 clearly states both hard prohibitions (never roll back DO storage; never copy DO's newer checkpoint to the bucket without staging replay).

### 1.4 E2E Stall Simulation (`scripts/e2e.sh:155-193`, `crates/rpl-publisher/tests/e2e.rs:532-646`)

**Fair test.** Putting `checkpoint-a` (`A_cp(N)`) back into local R2 while DO holds `B_cp(M)` (`N < M`) faithfully tests:
1. the exact stalled state (`failover_3_stalled`: three `POST /add-entry` calls return `503` with no `rpl-leaf-index`, R2's checkpoint stays `checkpoint-a`, and wrangler logs `copy 0 by genesis log key 1, copy 1 by genesis log key 0`);
2. the exact runbook CLI sequence (`wrangler r2 object get` → `rpl-ops resign-checkpoint` → `wrangler r2 object put`, verifying `checkpoint.stalled` equals `checkpoint-a` and cleaning up the temp key file);
3. Azul's `Ordering::Less` recovery path (`log_ops.rs:422-435`: `STAGING_KEY` validation + `apply_staged_uploads` + restoring DO's `B_cp(M)` to R2 + `read_edge_tiles`);
4. post-recovery continuity (`failover_4_after_the_recovery`: new entries land at `>= checkpoint_b.size` confirming no rollback, A's phase-1 receipts still serve and verify, and a new B-era seal extends phase 2's mirror history with no alarm).

*Nuance (not a defect):* Because phase 2 already completed before `checkpoint-a` was written back, the tiles for `[N, M)` were already present in R2 rather than missing before `apply_staged_uploads` ran. Actually dropping tiles before staging replay would require fault injection inside Azul itself; for an e2e without modifying Azul, this simulation exercises every reachable part of the stall and runbook.

### 1.5 Merge Resolution (`08f7cfd`)

**Clean.** Inspected `git show --cc 08f7cfd` and `git diff 6968df5..08f7cfd`:
- All three conflicts (`crates/rpl-log-worker/scripts/e2e.sh` header comment, `crates/rpl-publisher/README.md` e2e summary, `crates/rpl-publisher/tests/e2e.rs` scan-state helpers + failover phases) preserved both branches' additions cleanly, and `publisher_end_to_end` still calls `resume_from_saved_state` (`e2e.rs:369`).
- `Cargo.toml` dependencies in `rpl-log-worker`, `rpl-ops`, and `rpl-publisher` cleanly updated to `rpl-tlog = "0.5.0"`, matching `origin/main`.

### 1.6 `rpl-tlog` and `rpl-sig` Unchanged

Confirmed via `git diff origin/main...HEAD -- crates/rpl-tlog crates/rpl-sig`: **empty diff (zero changes)**.

---

## 2. Remaining Findings (Non-Blocking Nits Only)

1. **`crates/rpl-log-worker/README.md:319` (nit):** Says `"the bucket still holds A_cp(N) ... and none of the round's tiles"`. If the crash occurred partway through `apply_staged_uploads` or at `object.upload(CHECKPOINT_KEY)`, the bucket may already hold some or all of the round's tiles (Azul's replay is idempotent).
   - **Concrete fix:** Change `"and none of the round's tiles"` to `"and may be missing some or all of the round's tiles"`.
2. **`crates/rpl-log-worker/README.md:308-349` (nit):** The witnessed-phase refusal of `rpl-ops resign-checkpoint` is documented in `crates/rpl-ops/src/resign.rs:19-21`, but not mentioned in the README runbook (worth a parenthetical "timestamp-authority phase only" note).
   - **Concrete fix:** Add `"(timestamp-authority phase only; in the witnessed phase, policy.open requires k witness cosignatures)"` in step 3.
3. **`crates/rpl-ops/src/resign.rs:108-119` (nit):** `signer.sign_checkpoint(opened.checkpoint())` runs before checking whether canonicalizing the text would alter `input.text()`, doing a ~0.3 s composite signing only to discard it on non-canonical / extension-line inputs.
   - **Concrete fix:** Check `opened.checkpoint().to_text().to_bytes() != input.text()` (or compare canonical 3-line formatting) before calling `signer.sign_checkpoint`, keeping the post-sign check as defence in depth.

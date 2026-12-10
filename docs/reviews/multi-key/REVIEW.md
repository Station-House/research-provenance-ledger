# Cross-Model Review: Multi-Key Genesis and Standby-Key Failover (`rust/multi-key`)

- **Reviewer:** Neon
- **Scope:** `git diff origin/main...HEAD` (`d9085a1..84a598f`: `0775180`, `84a598f`)
- **Verdict:** **Approve** (0 blockers, 0 majors, 4 minors, 4 nits; two recommended pre-production follow-ups from Open Questions 1 and 3 below)

The implementation is cryptographically sound, fails closed across all audited paths, preserves `rpl-tlog` and `rpl-sig` untouched, and ships with a solid unit and e2e failover suite (`cargo test -p rpl-log-worker -p rpl-ops` passes 58 + 13 tests; `cargo fmt --all --check` passes).

---

## 1. Check-by-Check Assessment

### 1.1 Fail-Closed Soundness & Azul Verification (rev `21edb38`)

**Azul claims confirmed against checkout `21edb38f86711e82ae70872eda15037e7f4a2c2d`:**
- `tlog_checkpoint/src/lib.rs:451-497` (`open_checkpoint`): parses `Note::from_bytes` (line 458), runs `Note::verify` (line 459), collects `verifiers.key_ids()` (line 462), removes each verified signature's ID, and returns `CheckpointError::MissingVerifierSignature` (line 485) if any listed key ID was not observed. Its doc comment (lines 438-446) explicitly directs "any one of a set" callers to `Note::verify`.
- `signed_note/src/lib.rs:626-667` (`Note::verify`): looks up `(sig.name, sig.id)`, rejects on invalid signature (`InvalidSignature`, line 645), skips subsequent lines with the same `(name, id)` via `seen` (line 640), ignores `UnknownKey` lines (line 652), and rejects if `verified_sigs.is_empty()` (`UnverifiedNote`, line 664). `VerifierList::verifier` (lines 378-395) returns `AmbiguousKey` if two verifiers share `(name, id)`.
- `generic_log_worker/src/log_ops.rs:367-437` (`SequenceState::load`): reads DO `checkpoint` (`lock.get`, line 367), calls `checkpoint_verifiers` **once** (line 375), opens DO copy (line 377), fetches R2 `checkpoint` (line 394), and opens R2 copy with the **same** `&verifiers` (line 402).
- `generic_log_worker/src/cleaner_do.rs:290-313` (`current_size`): increments `subrequests` (line 291), reads R2 `checkpoint` (lines 292-301), calls `self.config.verifiers.verifiers()` (line 302), and calls `open_checkpoint` (line 303).
- `batcher_do.rs` and `frontend.rs` do not call `open_checkpoint` or `verifiers`.

**Fail-closed analysis:**
- **Outside-genesis keys can never open a checkpoint.** `GenesisCheckpointKeys::new` (`crates/rpl-log-worker/src/signer.rs:113-137`) builds `CompositeNoteVerifier`s exclusively from `genesis.log_keys()` bound to `LogBinding::rpl(genesis.origin(), genesis.pin())` and `SignatureKind::Checkpoint`. `verifiers_for` returns only a 1-element `VerifierList` drawn from `self.keys`, and Azul's `open_checkpoint` independently verifies that key's signature and `checkpoint_text.origin() == origin`.
- **Every genesis-key signature line is verified.** `signer_of` (`signer.rs:152-180`) iterates over all lines in `note.signatures()` without short-circuiting on `seen`. Every line matching `(origin, key_id)` of any genesis key must verify cryptographically, and the set of matching genesis keys must have cardinality 1. This is strictly stricter than Azul's `Note::verify`.
- **Edge cases:**
  - *Two-signature-line notes:* two different genesis keys (both valid, or one invalid in either order) fail closed (`more than one genesis log key` or `doesn't verify`). Same genesis key with one valid and one invalid line fails closed. (Two valid lines from the same genesis key over the same note text both verify and collapse to one `usize` in `signers`; harmless.)
  - *Unknown key IDs / non-genesis key with the same name (`origin`):* if the 4-byte key ID differs from all genesis keys (including Azul's grease lines), `signer_of` skips it and still requires a valid genesis signature; if the 4-byte key ID collides with genesis key `i`, `self.keys[i].verify` rejects it.
  - *Key-ID collisions between genesis keys:* rejected both by `Genesis::new` (`crates/rpl-tlog/src/genesis.rs:340`) and defensively by `GenesisCheckpointKeys::new` (`signer.rs:132-135`).
- **Attacker with R2 write access (holding no genesis key):**
  - *Forged open:* impossible; Azul re-verifies with a genesis key.
  - *Rollback or DO/R2 split:* impossible. In `SequenceState::load`, DO's `stored_checkpoint` (not writable by an R2 attacker) is authoritative (`log_ops.rs:513`). If an R2-writer replaces R2 `checkpoint` with an older checkpoint signed by the *same* genesis key, Azul hits `Ordering::Less` (`log_ops.rs:422`), replays `STAGING_KEY`, and restores DO's `stored_checkpoint` to R2. If an R2-writer swaps R2 `checkpoint` during the TOCTOU window between `SequencerCheckpoints::read` and Azul's `object.fetch`, Azul still verifies the fetched bytes under the chosen genesis key and enforces `c1.size() <= c.size()` (with hash equality when `Equal`), never adopting R2's bytes into `SequenceState::checkpoint`.
  - *Liveness DoS:* an R2-writer can stall `SequenceState::load` after a failover by replaying an old A-signed checkpoint into R2 while DO holds B's checkpoint (causing `verifiers_for` to see two keys). This is fail-closed and does not expand the threat model, since an R2-writer could already stall `load` in single-key mode by corrupting or deleting R2's `checkpoint` or edge tiles.

### 1.2 Completeness Across Failover

All audited components work across a failover; nothing still checks stored or historical artifacts against only the active key:
- **Receipts (kind 2):** `batch_writer.rs:89` (`check_existing`) uses `ReceiptBatch::open(&existing.note, policy)` (all genesis keys); `batch_writer.rs:150` (`parse_checkpoint`) only parses checkpoint text so a pending callback from an A-era round replays cleanly under B; `frontend.rs` serves stored `BatchObject`s without active-key checks.
- **Seal records (kind 3) & `/seal`'s `trusted_head`:** `seal.rs:284-299` (`current_head`) opens R2's checkpoint via `policy.open` (all genesis keys); `seal.rs:507` (`check_for_append`) uses `policy`; `seal.rs:509` sizes the new record with the active signer's algorithm (correct, since the active signer signs it).
- **Seal nudge (`/seal/nudge`):** `seal.rs:397` uses `current_head(self.store, self.policy)` (all genesis keys) and appends an unsigned nudge entry.
- **Batcher (`batcher_do.rs`):** passes opaque entry blobs to the sequencer; no key checks.
- **Frontend (`frontend.rs`):** no signature checks (`tree_size` and `read_batch` only parse).
- **Idle-round signature cache (`signer.rs:238-287`):** in-memory only, so restarting with key B starts empty and signs the first round with B.
- **`rpl-publisher`:** uses `WitnessPolicy::from_genesis` throughout and budgets seal records with `longest_key_algorithm()` (`crates/rpl-publisher/src/config.rs:217-224`).

### 1.3 Open Question 1: First-Round-After-Failover Crash Window

**Can `rpl-log-worker` open each copy with its own key's list without changing Azul?**
No. In Azul rev `21edb38`, `generic_log_worker/src/log_ops.rs:375` invokes `CheckpointSource::verifiers()` once and reuses that single `&VerifierList` for both `open_checkpoint(..., &stored_checkpoint)` (line 377) and `open_checkpoint(..., &sth)` (line 402). Because `open_checkpoint` requires *every* listed key to have signed, no single `VerifierList` can open both a B-only DO copy and an A-only R2 copy.

**Assessment of the options:**
- **(a) Stated residual + operator runbook — recommended for v0.4.0.** The window is narrow (only the single first round after a rare failover, between `lock.swap_and_put` at `log_ops.rs:1166` and `object.upload(CHECKPOINT_KEY)` at `log_ops.rs:1198`) and fails closed. However, the current wording in `README.md:161-163` ("bringing the bucket's tiles and checkpoint up to the Durable Object's copy") is hazardous if improvised: Cloudflare Workers has no stock CLI to read DO multipart `staging` keys, blindly copying DO's `B_cp(M, H_M)` to R2 skips `apply_staged_uploads` and publishes a broken checkpoint with missing tiles, and rolling back DO to `A_cp(N, H_N)` risks equivocation.
- **(b) Narrow automatic repair (idle-only, in `verifiers()`) — skip.** It mutates R2 inside a read-only `CheckpointSource::verifiers` method, only covers idle rounds (`size(DO) == size(R2)`), and still leaves non-idle rounds requiring a runbook. Extending (b) to auto-re-sign R2's A-signed checkpoint inside `verifiers()` is also undesirable: an R2-writer attacker could turn `verifiers()` into a signing oracle over historical A-signed checkpoints.
- **(c) Upstream Azul change — recommended long-term fix.** Changing `generic_log_worker` so `SequenceState::load` and `GenericCleaner::current_size` either pass `&[u8]` per note to `verifiers_for(note)` (preserving `rpl-log-worker`'s strict single-key check) or open each note with an "any one listed key" helper (per `tlog_checkpoint/src/lib.rs:442-446`) eliminates **all** of these warts simultaneously:
  1. closes the first-round-after-failover crash window for *both* idle and non-idle rounds;
  2. eliminates the Cleaner's extra uncounted R2 read (Open Question 2) and the Sequencer's extra DO/R2 reads;
  3. eliminates the TOCTOU window and the R2 era-rollback DoS.

**Safe operator runbook for (a) — works for both idle and non-idle rounds, with zero DO storage surgery:**
1. Confirm from Sequencer logs that the stall is `"the stored checkpoint copies are signed by different genesis log keys (0 and 1)"` (DO has B, R2 has A) and not tampering or the reverse order.
2. Download R2's current `checkpoint` (`A_cp`), back it up, and verify it offline against the genesis `WitnessPolicy` to extract its verified `(origin, N, H_N)` and confirm `N` matches the pre-failover log state.
3. Using the standby key B (which the operator already holds for the failover), sign that **exact same** `CheckpointText` (`<origin>\n<N>\n<base64(H_N)>\n`) under kind 1 and `LogBinding::rpl(origin, pin)` to produce `B_cp(N, H_N)`. *(Re-signing an already-published tree head with B introduces no new tree state and cannot equivocate.)*
4. Upload `B_cp(N, H_N)` to R2 at key `checkpoint` (`Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store`).
5. Trigger a Sequencer reload (next alarm or request). Both DO (`B_cp(M, H_M)`) and R2 (`B_cp(N, H_N)`) now open under `[B]`:
   - If the crashed round was **idle** (`N == M`, `H_N == H_M`), Azul takes `(Ordering::Equal, true)`, verifies edge tiles, and resumes.
   - If the crashed round was **non-idle** (`N < M`), Azul takes `(Ordering::Less, _)` (`log_ops.rs:422`), automatically replays DO's `STAGING_KEY` tiles to R2 (verifying `(staged_size == M, staged_hash == H_M)`), overwrites R2 `checkpoint` with DO's `B_cp(M, H_M)`, verifies edge tiles, and replays `PendingCheckpointCallback` for the receipt batch `[N, M)`.
6. **Hard prohibitions to state in the runbook:**
   - **Never** roll back DO storage's `checkpoint` to R2's `A_cp` (equivocation risk if `B_cp(M, H_M)` or any tile for `[N, M)` was already written or observed).
   - **Never** copy DO's `B_cp(M, H_M)` to R2 when `M > N` without replaying `STAGING_KEY` first (Azul would see `Equal`, skip `apply_staged_uploads`, and leave R2 serving a checkpoint with missing tiles).

### 1.4 Open Questions 2–3

- **Open Question 2 (Cleaner's extra R2 read vs `SUBREQUEST_LIMIT = 1000`):** Safe and **cannot livelock**. In `generic_log_worker/src/cleaner_do.rs:164-168`, `current_size()` is only called when `current_size < cleaned_size + STEP`, and `new_size` is persisted to `CURRENT_SIZE_KEY` at line 167 *before* the cleaning loop. If a large backlog run hits Cloudflare's 1000-subrequest cap on its 1001st real op (the final `delete_multiple` at line 197), `clean_log` errors and logs a warning, but the next alarm sees `current_size >= cleaned_size + STEP`, skips `current_size()` completely, makes 0 uncounted reads, and succeeds. Upstream Azul option (c) removes the extra read altogether.
- **Open Question 3 (Code-1-only signing vs genesis keys with codes 2–3):** **`rpl-ops genesis` should refuse (not warn)** any log key whose algorithm isn't code 1 (`LOG_KEY_ALG`), and `rpl-log-worker/build.rs` should enforce the same check on its embedded genesis. Because `signer.rs:54-59` hardcodes `LOG_KEY_ALG` (code 1), a code-2 or code-3 standby key pinned in an immutable genesis is a silent failover landmine (code 3 even shares the 96-byte secret length with code 1, and also shrinks `rpl-publisher`'s TSA token budget via `longest_key_algorithm()`). `rpl-ops genesis` (`check_log_keys`) already refuses sequencer-specific incompatibilities that `rpl-tlog` permits (Azul grease collisions), so refusing un-loadable algorithms there is consistent and fails fast while `rpl-tlog` remains algorithm-agnostic.

### 1.5 Tests

The e2e failover (`crates/rpl-log-worker/scripts/e2e.sh` + `crates/rpl-publisher/tests/e2e.rs`) genuinely proves continuity across failover:
- Phase 1 produces A-signed receipts, an A-signed checkpoint, and a mirrored A-era seal verified by `check-mirror`.
- Wrangler stops, `.dev.vars` switches to the standby key B on the same `--persist-to` state, and wrangler restarts.
- Phase 2 confirms the live checkpoint becomes B-signed (`size >= checkpoint_a.size`), A's saved checkpoint still opens, A's receipts still verify both from disk and re-fetched via `GET /receipt/<i>` (still carrying A's batch signature), new entries get B-signed receipts, `seal-once` seals under B (proving B's checkpoint extends A's mirrored head), `check-mirror` (library and CLI) scans from genesis with no alarm and counts both A's and B's seals, and phase 1's mirror history is a byte-identical prefix of phase 2's.
- A few minor negative unit tests are missing (listed in Findings below).

### 1.6 Public API (`rpl-tlog`, `rpl-sig`)

Confirmed via `git diff origin/main...HEAD -- crates/rpl-tlog crates/rpl-sig`: **zero changes** to `rpl-tlog` or `rpl-sig`.

---

## 2. Findings

### Blockers
None.

### Majors
None.

### Minors

1. **`crates/rpl-ops/src/main.rs:296-310` and `crates/rpl-log-worker/build.rs:63-71` — Refuse non-code-1 log keys until the Worker can load them (Open Question 3).**
   `rpl-log-worker/src/signer.rs:54-59` only decodes `LOG_SIGNING_KEY` as `LOG_KEY_ALG` (code 1), so pinning a code-2 or code-3 standby key produces an immutable genesis whose standby key fails to load during failover.
   - **Concrete fix:** In `rpl-ops::check_log_keys`, reject `key.algorithm() != LOG_KEY_ALG` with an error stating that `rpl-log-worker` currently loads code-1 signing keys only (matching the existing Azul grease-collision check), and add the matching `assert!` in `crates/rpl-log-worker/build.rs` after `Genesis::from_bytes`. Add a unit test in `crates/rpl-ops/src/main.rs` verifying code 2/3 is rejected.

2. **`crates/rpl-log-worker/README.md:156-163` — Document the safe recovery procedure and prohibitions for the first-round-after-failover crash window (Open Question 1).**
   The residual paragraph says "Recovering needs the bucket's tiles and checkpoint brought up to the Durable Object's copy, which no tool here does yet", which omits the safe R2 re-sign path and could tempt an operator into either rolling back DO storage (equivocation risk) or copying DO's checkpoint to R2 without replaying `staging` (broken public checkpoint with missing tiles).
   - **Concrete fix:** Expand the residual note (or add a short runbook subsection) with the safe B-re-sign-R2 steps from §1.3 above and explicit "never roll back DO / never overwrite R2 with DO's newer checkpoint without replaying staging" warnings.

3. **`crates/rpl-log-worker/src/signer.rs:384-387` — Test fixture does not match its comment ("same origin and pin").**
   `let outside = signer(&genesis_with(&kc), &kc);` signs under `genesis_with(&kc)`'s pin rather than `t.genesis.pin()`, even though the comment says `"signing under the same origin and pin"`. (It still tests the "no genesis log key" branch because `kc`'s key ID is unknown, so soundness isn't affected.)
   - **Concrete fix:** Build `outside` with `LogSigner::with_binding(LogBinding::rpl(origin, t.genesis.pin()).unwrap(), kc, UnwrapErr(SysRng))` (matching `batch_writer.rs:469` and `seal.rs:840`).

4. **`crates/rpl-log-worker/src/signer.rs:378-455` (and `seal.rs:802-851`) — Missing negative unit tests for domain separation, mixed-copy tampering, and name/ID boundary cases.**
   - **Concrete fix:** Add unit tests in `signer.rs` for:
     1. *Kind separation:* a note signed by genesis key A with `SignatureKind::ReceiptBatch` (kind 2) or `SignatureKind::SealRecord` (kind 3) is refused by `signer_of` (`doesn't verify`).
     2. *Mixed-copy tampering in `verifiers_for`:* `[valid_a, outside]` and `[outside, valid_a]` both fail closed (models DO-valid + R2-tampered).
     3. *Different name, colliding key ID:* a `NoteSignature` with `KeyName::new("other.example/log")` and `id = t.a.key_id()` is ignored by `signer_of` (alone -> `"no genesis log key"`; alongside valid `t.b` -> `Ok(1)`, not rejected as two genesis keys).
     4. *Reversed invalid-line order:* `[bad_a, a_line]` refused alongside `[a_line, bad_a]` (at `signer.rs:437`).
     5. *(Optional, `seal.rs:802`)* `/seal/nudge` succeeding when the bucket's checkpoint is A-signed and the active key is B.

### Nits

1. **`crates/rpl-log-worker/src/cleaner_do.rs:27-28` — Doc comment order of R2 reads.**
   Says `"read from the bucket just before (one more read per cleaning run)"`. In Azul (`generic_log_worker/src/cleaner_do.rs:292-302`), Azul reads the bucket *first* and calls `verifiers()` *after*, and only on runs where `current_size < cleaned_size + STEP` (at most once per run).
   - **Concrete fix:** Change `"just before (one more read per cleaning run)"` to `"beside Azul's read (at most one extra read per cleaning run)"`.

2. **`crates/rpl-log-worker/src/cleaner_do.rs:140` — Test helper hardcodes `GENESIS.origin()`.**
   `cleaner_size` passes `GENESIS.origin()` to `open_checkpoint` rather than taking `origin: &str` (works only because `genesis_with_keys` clones `GENESIS.params()`).
   - **Concrete fix:** Pass `origin: &str` to `cleaner_size` (or read `v.keys` / `genesis.origin()`).

3. **`crates/rpl-log-worker/scripts/e2e.sh:141` — Preserve permissions when backing up `.dev.vars`.**
   `cp .dev.vars "$state/active.vars"` relies on `$state`'s `0700` permissions rather than preserving `0600` on the copied file.
   - **Concrete fix:** Use `cp -p .dev.vars "$state/active.vars"`.

4. **`review/multikey-report.md:11` — Minor Azul line-number slip in report.**
   Cites `Note::verify` at `tlog_checkpoint/src/lib.rs:458` and the doc comment at `432-443`; at rev `21edb38`, `Note::verify` is line `459` (`458` is `Note::from_bytes`) and the doc comment is lines `435-446`. (No code impact.)

# Review: `rpl-tlog` (`tlog-api-v0.1.0`)

*Note: No Rust toolchain (`cargo`) was available in the review environment; all findings below are from static inspection of `crates/rpl-tlog`, `SPEC.md`, and the pinned Azul sources in `review/azul/` (rev `21edb38`).*

---

## Blockers

### B1. `time::committed_before` is unsound under second-granularity cosignature truncation, overflows silently via `saturating_add`, and uses `<=` instead of `<`
- **Location:** `crates/rpl-tlog/src/time.rs:12-28`, `review/azul/tlog_cosignature/src/cosignature_v1.rs:45,173`, `review/azul/tlog_cosignature/src/subtree_v1.rs:341,523`
- **Problem & failing scenarios:**
  1. **999 ms downward truncation bias:** C2SP `cosignature/v1` (and `subtree/v1`) timestamps are integer Unix seconds (`timestamp / 1000`, then `ts * 1000` on extraction). An honest witness whose clock reads `100_999 ms` emits `100_000 ms`. Suppose a beacon round publishes at `deadline = 105_000 ms` and `P_clock_skew = 5_000 ms`. An attacker observes the public beacon at `105_000 ms` and submits a record at `105_900 ms`; an honest witness whose clock is `5_000 ms` slow (within skew) reads `100_900 ms` and signs `100` s (`100_000 ms`). `committed_before(&cp, 105_000, 5_000)` computes `100_000 + 5_000 <= 105_000` and returns **`Some(true)`** — **900 ms after the beacon was already public**. Even following the doc's advice to pass `margin + 1` (`5_001`) still fails for `deadline = 105_001` when the record is submitted up to 998 ms late.
  2. **`saturating_add` overflow:** If `t = u64::MAX - 10`, `margin_ms = 60_000`, and `deadline = u64::MAX`, `t.saturating_add(margin_ms)` saturates to `u64::MAX`, and `u64::MAX <= u64::MAX` returns **`Some(true)`** even though mathematically `t + margin_ms > deadline`.
  3. **Non-strict bound (`<=` vs `<`):** SPEC §7.6 and O3 require strict `round_time(r) > T_ckpt + P_clock_skew`, and the function is named `committed_before`, yet it implements `<=` and asks callers to pass `margin + 1` (which also risks overflow at `u64::MAX`).
- **Suggested fix:** Use checked arithmetic, enforce strict `<`, and account for the 1-second (999 ms) cosignature floor truncation explicitly (because an honest witness signing `ts` seconds had clock time `< (ts + 1) * 1000`):
  ```rust
  pub fn committed_before(
      cp: &CosignedCheckpoint,
      deadline: UnixMillis,
      margin_ms: u64,
  ) -> Option<bool> {
      // Cosignature timestamps are floored to whole seconds, so the witness's
      // clock at cosigning could be up to 999 ms later than `t`.
      cp.latest_cosign_time().map(|t| {
          t.checked_add(999)
              .and_then(|upper| upper.checked_add(margin_ms))
              .is_some_and(|bound| bound < deadline)
      })
  }
  ```

### B2. Unchecked `ts * 1000` in Azul's `CosignatureV1NoteVerifier::extract_timestamp_millis` allows 1 compromised witness to panic or wrap timestamps in `WitnessPolicy::open`
- **Location:** `crates/rpl-tlog/src/witness.rs:151-155`, `review/azul/tlog_cosignature/src/cosignature_v1.rs:168-174`
- **Problem & failing scenario:** `CosignatureV1NoteVerifier::verify` accepts any valid Ed25519 signature over any 64-bit `sig_timestamp`, including `ts > u64::MAX / 1000` (`>= 18_446_744_073_709_552`). Immediately afterwards, `WitnessPolicy::open` calls `key.extract_timestamp_millis(sig.signature())?`, which executes `Ok(Some(ts * 1000))` (unlike `subtree_v1.rs:523`, which uses `checked_mul(1000)`).
  - In debug builds or release builds with `overflow-checks = true`, **a single compromised witness** (within the tolerated `f < k` bound) crashes every verifier and relying party with an arithmetic overflow panic.
  - In release builds without overflow checks (e.g. `wasm32` Workers), `ts * 1000` **silently wraps modulo `2^64`**, storing a fabricated millisecond timestamp in `CosignedCheckpoint::cosign_times` that does not match the signed cosignature.
- **Suggested fix:** Patch upstream Azul (`cosignature_v1.rs:173` -> `ts.checked_mul(1000).ok_or(NoteError::Timestamp)?`) and bump the pinned rev before tagging. If a workaround is needed before bumping Azul, wrap or validate witness verifiers so `ts` is checked before multiplying by `1000` (or represent cosignature timestamps in seconds at the witness boundary).

### B3. `ClientState::gate` takes `&self` and drops `Alarm::Clash`, breaking sticky alarms and the model's equivocation property
- **Location:** `crates/rpl-tlog/src/client.rs:434-452`
- **Problem & failing scenario:** When `gate` compares a decision's checkpoint `cp` against `self.mirror_max` and finds neither extends the other, it returns `Ok(Gate::Refuse(Alarm::Clash { .. }))` without recording the alarm in `self.alarms` (because `gate` takes `&self`).
  - Scenario: A relying party calls `runner.compare(&[a], &world)` (branch A, `mirror_max = Some(a)`). It then receives a cosigned decision checkpoint `b` (branch B, a split view) and calls `runner.gate(&b, &world)` -> `Gate::Refuse(Alarm::Clash)`. `runner.alarms()` is still empty! On the next call `runner.gate(&a, &world)`, `runner` returns **`Gate::Act`** even though it already witnessed a cryptographic split view (violating the model's "two seen checkpoints with no consistency proof between them ⇒ alarm" and `client.rs:144` "Every alarm is sticky"). Persisting `runner.snapshot()` also loses the clash.
  - Because changing `&self` to `&mut self` is a breaking API change, dependants pinning to `tlog-api-v0.1.0` will be broken when this is fixed.
- **Suggested fix:** Change `ClientState::gate` to take `&mut self` and push `Alarm::Clash` onto `self.alarms` before returning `Ok(Gate::Refuse(alarm))`.

### B4. `ClientState::compare(&[CosignedCheckpoint])` and `ClientSnapshot.mirror_seen: Vec<Checkpoint>` do not scale and cannot compose with `CheckpointMirror::entries_from`
- **Location:** `crates/rpl-tlog/src/client.rs:232,346-364`, `crates/rpl-tlog/src/mirror.rs:10-20`
- **Problem & failing scenarios:**
  1. **Unbounded state & O(N) crypto per poll:** `compare` requires the caller to pass the **entire** mirror from index `0` as `&[CosignedCheckpoint]`, and `ClientSnapshot` exposes `pub mirror_seen: Vec<Checkpoint>`. For a log sealing every few minutes (~100k–500k checkpoints/year), `ClientSnapshot` grows without bound in CLI disk state / Worker KV, and a cold-started client or Worker must download and verify `k + 1` signatures for every historical mirror entry on every run.
  2. **Broken composition with `CheckpointMirror::entries_from(start)`:** `mirror.rs:19` fetches incrementally from `start`, yet `compare` demands `0..len` (and `ClientState` doesn't even expose `pinned_len` without cloning the full `ClientSnapshot`). If a caller caches `0..start` locally and appends `entries_from(start)` to build the slice for `compare`, `compare`'s head-pin check only compares the caller's own local cache against `mirror_seen` and **never detects a remote rewrite** of `0..start`.
  3. **O(N²) proof re-verification with `ProofCache`:** When catching up `N` new mirror entries via the fetch-and-retry `ProofCache` loop, `compare` fails on entry `i` with `Err(MissingProof)` and restarts the loop from `pinned_len` on retry, re-running `verify_extends` on entries `pinned_len..i` every time (`N(N-1)/2` verifications and `N` strictly sequential network round trips).
- **Suggested fix:** Before freezing the API:
  - Replace `pub mirror_seen: Vec<Checkpoint>` in `ClientSnapshot` with a compact head pin (e.g., `(pinned_len: u64, head_hash: Hash)` over the mirrored checkpoints/notes, or a Git commit OID / authenticated mirror head) and hide `ClientSnapshot` internals behind accessors or `#[non_exhaustive]`.
  - Support incremental comparison (e.g., `compare_append(&mut self, prefix_proof_or_pin, new_entries, proofs)` or a two-step "needed proofs" planner `compare_needed_proofs(...) -> Vec<MissingProof>` so async callers can fetch proofs in parallel in one batch instead of `N` sequential retries).

### B5. `tiles` API signatures cannot be implemented without breaking changes
- **Location:** `crates/rpl-tlog/src/tiles.rs:14-31,51-75`, `review/azul/tlog_core/src/lib.rs:42-64`
- **Problem & failing scenarios:**
  1. **`TlogError` cannot distinguish missing tiles from corrupt tiles:** `TileSet::{consistency_proof, inclusion_proof, entries}` return `Result<..., TlogError>`, whose doc comments say *"A missing tile, a malformed bundle, or entries that don't hash to `cp.root`"*. Look at `tlog_core::TlogError` (`review/azul/tlog_core/src/lib.rs:42-64`): it has **no `MissingTile(TilePath)` variant and no `MalformedBundle` variant**. An async Worker/CLI cannot programmatically tell whether to fetch a missing tile and retry vs. treat the log as misbehaving (`Ok(None)` in `ConsistencyProofs`). Fixing this once `tiles` is implemented will force changing the error type (breaking change).
  2. **Path-planning helpers cannot report invalid arguments:** `consistency_tiles(old_size, new_size)`, `inclusion_tiles(index, size)`, and `entry_bundles(range, size)` return bare `Vec<TilePath>` rather than `Result<Vec<TilePath>, TileError>`. On invalid inputs (`old_size > new_size`, `index >= size`, `size == 0`, `range.start > range.end`, `range.end > size`, or `size > 2^63 + 1` where `tlog_core::consistency_proof_indexes` errors), the implementation must either panic (DoS on untrusted inputs) or silently return `vec![]` (masking bugs).
  3. **Missing verification-tile planner for `entries`:** `TileSet::entries(&self, cp, range)` promises to verify each entry against `cp.root` *"through the hash tiles"*, but `tiles.rs` provides no function telling callers which hash tiles to fetch alongside `entry_bundles(range, cp.size)` (nor `TileSet::contains(&self, path: &str)` to avoid re-fetching cached tiles).
- **Suggested fix:** Introduce a crate-local `TileError` enum (e.g., `MissingTile(TilePath)`, `MalformedBundle`, `InconsistentRoot`, `InvalidRange`, `Tlog(#[from] TlogError)`), return `Result<Vec<TilePath>, TileError>` from the tile-path functions, add `TileSet::contains` and `entry_hash_tiles(range, size)` (or a combined `entry_tiles(range, size)`), and provide a `ConsistencyProofs` adapter over `TileSet` (mapping `MissingTile` to transport/retry `Err` and hash mismatch to `Ok(None)`).

### B6. `WitnessPolicy` is `!Send + !Sync`, cannot support key rotation, and forces dependants to mirror Azul's git pins
- **Location:** `crates/rpl-tlog/src/witness.rs:53-113`, `crates/rpl-tlog/Cargo.toml:11-19`, `review/azul/signed_note/src/lib.rs:370`
- **Problem:**
  1. **`!Send + !Sync`:** `WitnessPolicy::new` takes `Box<dyn NoteVerifier>` (no `+ Send + Sync`) and stores `signed_note::VerifierList` (whose `HashMap` also holds `Box<dyn NoteVerifier>` without `Send + Sync`). Consequently, `WitnessPolicy` cannot be stored in `Arc<WitnessPolicy>` or held across `.await` points in Tokio/multi-threaded native CLIs, replayers, or custodian services.
  2. **No key rotation or multi-epoch mirror support:** `WitnessPolicy::new` allows only one `log` verifier and rejects duplicate witness names (`witness.rs:85-89`). During a log key rotation, a witness key rotation, or a witness migration from Ed25519 `cosignature/v1` to ML-DSA-44 `subtree/v1` (SPEC Q7), a single `WitnessPolicy` cannot verify both old and new checkpoints (breaking full-mirror verification on `ClientState::compare`).
  3. **Unusable public constructor without re-exported/dependent crates:** `WitnessPolicy::new` requires `Box<dyn signed_note::NoteVerifier>`, yet `rpl-tlog` neither re-exports `NoteVerifier` nor depends on `tlog_cosignature` in `[dependencies]` (it is only in `[dev-dependencies]`), nor provides a `from_vkeys` constructor. Every dependant must manually duplicate the exact `cloudflare/azul` git commit pin in its own `Cargo.toml` to construct a `WitnessPolicy`.
- **Suggested fix:** Move `tlog_cosignature` to `[dependencies]` (or behind a default feature), add `WitnessPolicy::from_vkeys(origin, log_vkeys: &[&str], witnesses: &[&[&str]], k)` (allowing multiple active/rotated keys per logical identity while still counting each witness identity at most once), re-export `NoteVerifier`, and bound verifiers by `Send + Sync` (storing them in an internal `Send + Sync` map implementing `signed_note::Verifiers` so `WitnessPolicy: Send + Sync`).

### B7. Empty-tree checkpoints with non-`EMPTY_HASH` root bypass `WitnessPolicy::open`, `verify_extends`, `extends`, `compare`, and `gate`
- **Location:** `crates/rpl-tlog/src/witness.rs:136-171`, `crates/rpl-tlog/src/checkpoint.rs:52-60`, `crates/rpl-tlog/src/client.rs:64-66,368-371,443-451`
- **Problem & failing scenario:**
  - `CheckpointText::from_bytes`, `Ed25519NoteVerifier`, `CosignatureV1NoteVerifier`, and `WitnessPolicy::open` all accept a signed checkpoint `bad = Checkpoint { origin, size: 0, root: BAD_HASH }` where `BAD_HASH != EMPTY_HASH` (unlike `SubtreeV1NoteVerifier`, which explicitly rejects it).
  - `checkpoint::verify_extends(&bad, &bad, &[])` returns **`true`** via the `old.size == new.size` shortcut at `checkpoint.rs:56-58`, **diverging from `tlog_core::verify_consistency_proof`** (`review/azul/tlog_core/src/lib.rs:992-997`), which rejects `m == 0 && m_hash != EMPTY_HASH` and `n == 0 && root_hash != EMPTY_HASH`. `client::extends(&bad, &bad, proofs)` has the same shortcut (`client.rs:64-66`).
  - In `ClientState::compare(&[bad], &proofs)` (for a relying party at genesis), `max` becomes `Some(bad)` without validation, `compare` returns `CompareVerdict::NothingHeld` (no alarm), and `runner.gate(&bad, &proofs)` returns **`Gate::Act`** on an invalid empty-tree checkpoint.
- **Suggested fix:**
  1. In `WitnessPolicy::open`, reject `text.size() == 0 && *text.hash() != EMPTY_HASH` with `WitnessError::MalformedCheckpoint`.
  2. In `checkpoint::verify_extends`, delegate directly to `verify_consistency_proof(proof, new.size, new.root, old.size, old.root).is_ok()` (after checking `old.origin == new.origin && old.size <= new.size`), since `tlog_core::verify_consistency_proof` already handles `old.size == new.size` and validates `EMPTY_HASH` for size `0`.
  3. In `client::extends`, check `if old.size == 0 && old.root != EMPTY_HASH { return Ok(false); }` before the `old.size == new.size` check.

---

## Major

### M1. A single faulty/compromised witness or injected signature line causes `WitnessPolicy::open` to reject a valid `k`-of-`n` checkpoint
- **Location:** `crates/rpl-tlog/src/witness.rs:135`, `review/azul/signed_note/src/lib.rs:634-662`
- **Problem & failing scenarios:** `WitnessPolicy::open` calls `note.verify(&self.verifiers)?`. In Azul's `Note::verify`:
  1. Any signature line whose `(name, id)` matches a configured witness (e.g., `w4` in a 4-of-5 policy) but fails verification immediately aborts with `Err(NoteError::InvalidSignature)`, rejecting the entire note even when the log and 4 honest witnesses (`w0..w3`) validly signed it. Because witness names and 4-byte key IDs are public, **any** untrusted relay, mirror submitter, or single Byzantine witness can poison a valid 4-of-5 checkpoint (breaking the SPEC §7.4 tolerance of `n - k` faulty witnesses unless the sequencer strictly pre-verifies every cosignature and mirrors are immutable to third parties).
  2. `Note::verify` deduplicates `(name, id)` on *first occurrence* (`signed_note/src/lib.rs:640-649`): `[invalid(w0), valid(w0)]` is rejected with `InvalidSignature`, while `[valid(w0), invalid(w0)]` is accepted.
- **Suggested fix:** Decide explicitly whether `WitnessPolicy::open` should follow C2SP `signed-note`'s strict SHOULD-reject or Byzantine `k`-of-`n` fault tolerance. For `k`-of-`n` resilience against 1-of-`n` poisoned/corrupted witness lines, verify each signature line individually against `self.verifiers`, ignore invalid witness lines (optionally logging/surfacing them), require a valid log signature, and count distinct witnesses with at least one valid timed cosignature. (At minimum, if strict rejection is kept intentionally to follow C2SP `signed-note`, document that sequencers MUST verify each witness cosignature before appending it and mirrors MUST reject mutated notes.)

### M2. `ClientState::compare` masks prior sticky alarms (`Rollback`, `MirrorFork`), loses the head pin after `MirrorFork`, and omits origin validation on the first mirror entry
- **Location:** `crates/rpl-tlog/src/client.rs:346-425`
- **Problem & failing scenarios:**
  1. **Returns `Verified` after sticky alarms:** If `serve` raised `Alarm::Rollback` (or an earlier `compare` raised `Alarm::MirrorFork`), a later `compare` does not check `self.alarms`. In particular, after `compare(&[a, b])` detects `MirrorFork`, lines `394-398` return early without updating `mirror_seen` (necessary so `mirror_max`'s prefix invariant isn't broken). If the mirror then drops `b` and serves `[a]`, a subsequent `compare(&[a])` sees `pinned_len == 0`, fails to detect the rewrite, updates `mirror_seen = [a]`, and returns **`Ok(CompareVerdict::Verified)`** even though `self.alarms()` contains `MirrorFork`. Callers switching on `CompareVerdict` without also checking `alarms().is_empty()` will treat an alarmed client as verified.
  2. **`checked = true` at genesis on `MirrorFork`:** When `self.latest.size == 0` and the mirror is forked, line `396` sets `self.checked = true` even though nothing is held (inconsistent with `NothingHeld` leaving `checked = false`).
  3. **Missing origin check on first mirror entry:** If `c = ClientState::new("log-A")` (at genesis) calls `c.compare(&[cp_from_log_B], &proofs)`, line `371` sets `max = Some(cp_from_log_B)` with no origin check, returning `NothingHeld` (no alarm), after which `c.gate(&cp_from_log_B, &proofs)` returns **`Gate::Act`** on a checkpoint from `"log-B"`.
- **Suggested fix:** Check `m.origin == self.latest.origin` for every mirror entry (alarming or returning an error on mismatch); only set `self.checked = true` when `self.latest.size > 0`; and either have `compare` surface an existing sticky alarm (e.g., if `self.alarms` already contains a `MirrorFork`/`MirrorRewritten`, refuse to return `Verified`) or document and return a `CompareVerdict` that cannot hide a sticky alarm.

### M3. Missing `T_ckpt` (median cosignature timestamp) and beacon upper-bound check required by SPEC §7.2, §7.6, O3, O9b, O15, O21, O23
- **Location:** `crates/rpl-tlog/src/time.rs:1-28`, `crates/rpl-tlog/src/witness.rs:199-206`
- **Problem:** `time.rs` only exposes `committed_before` using `latest_cosign_time()` (maximum). While `max` is sound for the upper bound ("existed by then") whenever `f < k`, SPEC §7.2 defines `T_ckpt` as the **median** of witness cosignature timestamps (O23, requiring `2f < k`), and SPEC §7.6 / O3 requires **both** `round_time(r) > T_ckpt + P_clock_skew` and `round_time(r) <= T_ckpt + P_beacon_lag` (plus O9b, O15, O21 all evaluate deadlines against `T_ckpt`).
  - Leaving dependants (CLI, replayer, custodian services) to compute median themselves from `CosignedCheckpoint::cosign_times()` invites consensus divergence on even-sized witness sets (e.g. `k = 4` in 4-of-5: lower median vs. upper median vs. floor average).
  - Also note the liveness mismatch with `max`: in a 4-of-5 policy, 1 compromised witness who participates in cosigning (instead of withholding) can set a far-future timestamp and make `committed_before` reject every beacon-using record in that checkpoint.
- **Suggested fix:** Add canonical `checkpoint_time(cp: &CosignedCheckpoint) -> Option<UnixMillis>` (with a clearly specified even-count rule matching the Lean proof of O23) and a beacon-window helper checking both `P_clock_skew` and `P_beacon_lag` (accounting for the 1-second cosignature granularity in both directions).

### M4. `Receipt` lacks wire encoding and `key_id`, and `receipt_status` trusts unverified receipts, operator-chosen `merge_deadline`, and pre-deadline checkpoints
- **Location:** `crates/rpl-tlog/src/receipt.rs:13-41,58-83`, `crates/rpl-tlog/src/api.rs:4-6`
- **Problem & failing scenarios:**
  1. **Missing wire format and key ID:** `api.rs:4-5` specifies that `POST <prefix>/add-entry` returns a `Receipt` as the HTTP body, yet `Receipt` has no `from_bytes` / `to_bytes` methods, no `key_id` (blocking log key rotation), and `Receipt::verify(&self, &dyn NoteVerifier)` will silently fail if given a checkpoint-only `NoteVerifier` rather than a raw Ed25519 verifier.
  2. **False `Overdue` on an older checkpoint:** `receipt_status` takes an arbitrary `&Checkpoint` and `now: UnixMillis`. If `receipt.merge_deadline = 1000`, `cp` is an older mirrored checkpoint from `t = 500` (before the entry was merged at `t = 900`), and `now = 1500`, `receipt_status` returns **`ReceiptStatus::Overdue`** even though the log merged the entry on time.
  3. **Operator-controlled `merge_deadline`:** `Receipt` stores both `sequenced_at` and `merge_deadline` as sequencer-signed fields and `receipt_status` checks `now > receipt.merge_deadline` without checking `merge_deadline` against `P_mmd` or verifying the receipt signature. A malicious sequencer can set `merge_deadline = u64::MAX`, defeating O9a unless submitters validate `sequenced_at` and `merge_deadline` at issuance time (and SPEC §7.2 states *"No guarantee reads a time field written by the operator"*).
- **Suggested fix:** Define the `rpl-receipt/v1` wire format (e.g., as a C2SP `signed-note` carrying `origin`, `leaf_index`, `entry_hash`, `sequenced_at`, `merge_deadline` — giving `key_id`, `from_bytes`/`to_bytes`, and `NoteVerifier` compatibility for free), add a verified receipt type (or verify inside `from_bytes`/`open`), take `&CosignedCheckpoint` in `receipt_status` so `Overdue` is judged against a mirrored checkpoint whose witness time `T_ckpt` has passed `merge_deadline`, and validate `merge_deadline <= sequenced_at + p_mmd` at receipt acceptance.

### M5. `check_overdue` allows timer-reset stalling, and polling loops accumulate unbounded duplicate alarms
- **Location:** `crates/rpl-tlog/src/client.rs:332,362,395,419,457-471`
- **Problem & failing scenarios:**
  1. **Unmirrored-timer reset attack:** `check_overdue(&mut self, held_since, now, bound_ms)` relies on the caller to supply `held_since`. If a caller records `held_since = now` each time `serve` returns `ServeOutcome::Accepted`, a malicious log can keep serving fresh extending checkpoints every few seconds without ever mirroring any of them, resetting `held_since` indefinitely so `UnmirroredOverdue` never fires.
  2. **Duplicate alarm growth:** Calling `check_overdue`, `compare`, or `serve` repeatedly in a daemon/Worker polling loop pushes a duplicate `Alarm` into `self.alarms` on every tick (`client.rs:332,362,395,419,469`), causing unbounded growth in `ClientSnapshot`.
- **Suggested fix:** Document (or track in `ClientState`) that `held_since` must be anchored to the *first* unverified acceptance (when `checked` transitions `true -> false` or from genesis, cleared only when `checked` becomes `true`), and deduplicate identical alarms (or cap/avoid re-pushing an already-recorded alarm).

### M6. `ClientSnapshot` exposes all fields publicly with no `#[non_exhaustive]` or optional `serde` support
- **Location:** `crates/rpl-tlog/src/client.rs:222-235`
- **Problem:** Every field of `ClientSnapshot` is `pub`, so any future state addition (fixing B4's `mirror_seen`, tracking `held_since` for M5, or adding a format version) will break every dependant that constructs or pattern-matches `ClientSnapshot`. Meanwhile, because there is no optional `serde` feature, every CLI and Worker must write its own boilerplate encoder/decoder for `ClientSnapshot`, `Checkpoint`, and `Alarm`.
- **Suggested fix:** Add an optional `serde` feature (`Serialize`/`Deserialize` on `ClientSnapshot`, `Checkpoint`, `Alarm`, `Receipt`) and consider making `ClientSnapshot` opaque or `#[non_exhaustive]` with versioned serialization before tagging a stable API.

### M7. Significant test gaps in `tests/model_runs.rs` — critical mutants in `client.rs` and `witness.rs` survive
- **Location:** `crates/rpl-tlog/tests/model_runs.rs:1-451`
- **Problem:** The model-run tests cover the main happy/unhappy paths cleanly, but leave several safety-critical branches completely unexercised. Every mutant below would pass the entire current test suite:
  1. `client.rs:317-319` (`ServeOutcome::Unchanged`): deleting the `if *cp == self.latest` branch (turning equal re-serves into `Accepted` and clearing `self.checked = false`) **survives** — no test serves `cp == self.latest`.
  2. `client.rs:322` (`self.checked = false` on `Accepted`): deleting `self.checked = false;` **survives** — no test calls `serve(new_cp)` after `c.checked()` is `true` and asserts `!c.checked()`.
  3. `client.rs:381-391` (`compare` chain check when `m.size > cur.size`): replacing lines `382-390` with `max = Some(m.clone())` (never verifying consistency when the mirror grows!) **survives** — every `MirrorFork` test forks at equal tree sizes (`[a(1), b(1)]` or `[x(2), y(2)]`), never on a larger entry.
  4. `client.rs:372-380` (`compare` chain check when `m.size < cur.size`): changing `m.size <= cur.size` to `m.size == cur.size` (or rejecting all out-of-order smaller entries, or skipping `extends` for `<`) **survives** — no test includes a mirror entry strictly smaller than `mirror_max`.
  5. `client.rs:396` (`self.checked = true` on `MirrorFork`): deleting `self.checked = true;` **survives** — no `MirrorFork` test checks `c.checked()`.
  6. `client.rs:401-402` (`CompareVerdict::NothingHeld`): changing `NothingHeld` to `Pending` **survives** — no test asserts `CompareVerdict::NothingHeld`.
  7. `client.rs:407` (`extends(top, &self.latest, proofs)`): replacing it with `top.size < self.latest.size => CompareVerdict::Pending` (skipping consistency proof when mirror is behind `latest`) **survives** — every `Clash` test uses equal-sized checkpoints.
  8. `client.rs:446-450` (`Gate::Refuse(Alarm::Clash)`): deleting the clash branch in `gate` (returning `Gate::Wait` whenever `!extends(cp, top)`) **survives** — no test exercises `gate` with a checkpoint that clashes against a non-forked mirror.
  9. `client.rs:463` (`check_overdue` guards): deleting `self.checked ||` or `self.latest.size == 0 ||` **survives** — `unmirrored_overdue` only tests an unchecked non-genesis client.
  10. `witness.rs:85-99` (`WitnessPolicy::new` validation): deleting duplicate-witness-name, witness-shares-log-name, and `k > n` checks **survives**.
  11. `witness.rs:138-143` (`OriginMismatch`): deleting the origin check in `WitnessPolicy::open` **survives**!
  12. `witness.rs:135,154`: rejecting notes with unknown/grease signatures (`!_unknown.is_empty()`) or deleting `UntimedCosignature` handling **survives** — no test opens a note with grease/unknown keys, forged signatures, malformed checkpoint text, or an untimed witness key.
  13. `ProofCache` is never tested with `compare`, `gate`, or `insert(..., None)` (withheld proof), and `consistent`, `receipt_status`, and `git_entry_path` have zero tests.
- **Suggested fix:** Add targeted regression tests for each of the 13 gaps above (especially `compare` fork on `m.size > cur.size`, out-of-order `m.size < cur.size`, different-size `Clash`, `gate` clash, `serve` re-clearing `checked`, `WitnessPolicy::open` origin mismatch + grease/unknown signatures, and `receipt_status`).

---

## Minor and nits

1. **`TileSet` usability (`crates/rpl-tlog/src/tiles.rs:35-76`):** `TileSet` has `insert` but no `contains(&self, path: &str) -> bool` or `get`, so callers cannot avoid re-fetching tiles they already hold.
2. **`ProofCache` key omits `origin` (`crates/rpl-tlog/src/client.rs:103,116-118`):** `ProofKey` is `(old.size, old.root, new.size, new.root)` without `origin`. Harmless for single-log caches, but could collide on `None` (withheld) entries if a cache is shared across logs. Also, in `compare`, when `self.latest == max` or `self.latest` was already proved against `max` during the mirror loop, `extends(&self.latest, top, proofs)` is queried a second time.
3. **`Receipt` missing `Eq` and unnecessary `Vec` allocation (`crates/rpl-tlog/src/receipt.rs:13,68`):** `Receipt` derives `PartialEq` without `impl Eq for Receipt {}` (unlike `Checkpoint` at `checkpoint.rs:22`). `receipt_status` calls `&proof.to_vec()` on every verification because Azul's `verify_inclusion_proof` takes `&Proof` (`&Vec<Hash>`) instead of `&[Hash]` (worth fixing upstream in Azul alongside B2).
4. **Missing ergonomic accessors and trait impls (`crates/rpl-tlog/src/client.rs:145-182,238-304`, `crates/rpl-tlog/src/witness.rs:53-126`):** `Alarm` lacks `fmt::Display` (and `Error`); `WitnessPolicy` lacks `Debug` and `origin(&self) -> &str`; `ClientState` lacks `origin(&self) -> &str`, `is_alarmed(&self) -> bool`, `mirror_max(&self) -> Option<&Checkpoint>`, and `mirror_len(&self) -> usize`.
5. **`usize` for mirror positions (`crates/rpl-tlog/src/mirror.rs:19,32,38`, `crates/rpl-tlog/src/client.rs:173-175`):** Using `u64` rather than `usize` for mirror indices/lengths avoids 32-bit vs. 64-bit mismatches between `wasm32-unknown-unknown` and native snapshots.
6. **Early policy validation (`crates/rpl-tlog/src/witness.rs:72-113`):** `WitnessPolicy::new` does not reject an empty or multiline `origin` (which can never match any `CheckpointText`).
7. **`MirrorRewritten` nuances (`crates/rpl-tlog/src/client.rs:351-364`):** `Alarm::MirrorRewritten` does not set `self.checked = true` (unlike `MirrorFork` and `Clash`), and pinning only `Checkpoint` (rather than the cosigned note/timestamps) means replacing cosignatures on a mirrored entry without changing `(origin, size, root)` is not detected as a rewrite.
8. **`memlog` always compiled (`crates/rpl-tlog/src/lib.rs:33`):** `pub mod memlog` is unconditionally compiled into production and `wasm32` builds; consider gating it behind a `memlog` / `test-utils` feature if binary size matters, or keep it explicitly documented as a test/conformance fixture.

---

## Verdict

The core verification structure of `rpl-tlog` is clean, readable, and closely mirrors the abstract log model — `verify_extends`'s `tlog_core` argument order, transport-error atomicity in `serve`/`compare`, and the incremental running-maximum prefix reduction on valid non-empty trees are sound in principle. However, **do not have dependants pin to `tlog-api-v0.1.0` yet**: there are real safety bugs in `time::committed_before` (999 ms cosignature truncation bypass and `saturating_add` overflow), Azul's `cosignature_v1` `ts * 1000` overflow, non-sticky `Alarm::Clash` in `ClientState::gate`, and unvalidated `(0, BAD_HASH)` empty-tree checkpoints, alongside API-level blockers (`tiles` error/return types, `!Send + !Sync` single-key `WitnessPolicy`, and O(N) `ClientState::compare` / `ClientSnapshot.mirror_seen`) that will force breaking changes as soon as `tiles`, async Workers, and key rotation are wired up. Fixing B1–B7 and closing the test-suite mutant gaps (M7) before cutting `tlog-api-v0.2.0` will give dependants a solid, durable API to pin against.

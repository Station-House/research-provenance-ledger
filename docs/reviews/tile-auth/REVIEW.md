# Review: `rust/tile-auth` (`rpl-tlog` 0.4.3, `rpl-publisher` 0.1.1)

**Verdict: Approve**

No blockers or majors. The cryptographic separation between unauthenticated tile reads and authenticated non-extension in `TileSet::prove_consistency` is sound, every workspace caller is covered, API compatibility holds for downstream default-features-off users, and nothing is mirrored after a tile authentication error. Below are the detailed verification notes, comments on the planned `PublishError::TileRead(TileError)` refactor, and minor/nit items to pick up in the fix round.

---

## Check-by-check assessment

### 1. Soundness (`TileSet::prove_consistency` & Azul's `TileHashReader`)

**Sound.** `TileSet::prove_consistency` (`crates/rpl-tlog/src/tiles.rs:338-369`) cannot return `Ok(None)` without authenticated evidence of non-extension.

Verified against pinned Azul commit `21edb38` (`tlog_tiles/src/tile.rs:581-701` and `tlog_core/src/lib.rs:894-1112`):

- **Root & parent authentication in `TileHashReader::read_hashes` (`tlog_tiles/src/tile.rs:581-701`):**
  1. `stx = tree_hash_indexes(self.tree_size)?` schedules `tiles[0..tree_hash_tile_count]` (lines 589-604). For any tree size $N > 0$ written in base 256 ($N = \sum_L d_L 256^L$, $0 \le d_L < 256$), every tile in `0..tree_hash_tile_count` is a partial tile at the right edge of its level $L$ with width $w = d_L \in [1, 255]$, and the intervals in `stx` at level $L$ partition $[0, d_L)$ completely.
  2. Lines 610-647 walk parent tiles up from each requested hash index until hitting an already-scheduled tile, then push full ($w = 256$) child tiles top-down so every tile at index `i >= tree_hash_tile_count` has its parent `p = tile.parent(1, self.tree_size)` already in `tile_order` at an index `*j < i`.
  3. `TileSetReader::read_tiles` (`crates/rpl-tlog/src/tiles.rs:108-125`) checks tile presence (`MissingTile`) and exact byte length (`tile.width() * 32`, returning `TlogError::InconsistentTile` -> `TileError::InconsistentRoot` on mismatch).
  4. Lines 663-671 recompute `th` over `stx` via `Tile::hash_at_index` -> `Tile::subtree_hash` (covering every byte of every tile in `0..tree_hash_tile_count`) and return `Err(TlogError::InconsistentTile)` if `th != self.tree_hash`.
  5. Lines 674-686 authenticate every full tile `i >= tree_hash_tile_count` against its already-authenticated parent `p`: `p.hash_at_index(&data[*j], stored_hash_index(p.l * p.h, tile.n)) == Tile::subtree_hash(&data[i])`, returning `Err(TlogError::InconsistentTile)` on mismatch.
  6. Only after every tile in `tiles` is authenticated against `new.root` does `read_hashes` extract and return hashes (lines 693-700).
- **Edge cases:**
  - **Empty `old` (`old.size == 0`):** `prove_consistency` (`tiles.rs:347-352`) returns `Ok(None)` iff `old.root != EMPTY_HASH || (new.size == 0 && new.root != EMPTY_HASH)` and `Ok(Some([]))` otherwise — decided purely from the signed checkpoints themselves, matching `tlog_core::verify_consistency_proof` (`tlog_core/src/lib.rs:992-997`), touching zero tile bytes.
  - **Equal sizes (`old.size == new.size > 0`):** `tiles.rs:353-355` returns `Ok(Some([]))` if `old.root == new.root`, else `Ok(None)` — direct equivocation between two signed checkpoints, touching zero tile bytes.
  - **Non-trivial range (`0 < old.size < new.size`):** `Subtree::subproof_indexes` is always non-empty (even when `old.size` is a power of 2, because the right sibling subtree is non-empty), so `consistency_proof(new.size, old.size, &hash_reader)` always invokes `TileHashReader::read_hashes`. Any tile authentication failure returns `Err(TileError::InconsistentRoot)` before `verify_consistency_proof` runs; reaching `verify_consistency_proof` guarantees every hash in `proof` is authenticated against `new.root`, so verification failure is authenticated evidence that `new`'s tree does not have root `old.root` at `old.size`.
  - **Wrong-length hash tile:** Caught in `TileSetReader::read_tiles` (`tiles.rs:116-121`) as `TlogError::InconsistentTile` -> `Err(TileError::InconsistentRoot)` before reaching `verify_consistency_proof`. (In `rpl-publisher`, tiles exceeding `MAX_HASH_TILE_LEN = 8192` are rejected earlier by the HTTP cap in `crates/rpl-publisher/src/log.rs:60-66, 111-116` as `PublishError::Http(TooLarge)`, also `Transient`.)
  - **Partial tile:** Every partial hash tile read by `TileHashReader` sits in `0..tree_hash_tile_count` and has all $w$ hashes partitioned by `stx` and hashed into `th == new.root`.
  - **Tile at level $\ge 1$:** Partial tiles at level $\ge 1$ authenticate directly into `th == new.root`; full tiles at level $\ge 1$ authenticate inductively against their level $L + 1$ parent in `tlog_tiles/src/tile.rs:674-686`.
  - **Entry bundles:** Not read by `prove_consistency`. In `TileSet::entries` (`tiles.rs:452-501`), leaf hashes are first authenticated through `TileHashReader`, then each bundle is strictly framed (`parse_entry_bundle` -> `TileError::MalformedBundle`) and every entry's `record_hash` is verified against its authenticated leaf hash (`TileError::InconsistentRoot`).

### 2. Completeness

Audited all tile-reading paths across the workspace; no remaining path turns unauthenticated tile bytes into an alarm, `Inconsistent`, `SealAlarm`, or HTTP 422:

- **`crates/rpl-tlog/src/client.rs`:** `serve`, `compare`, and `gate` all go through `extends` -> `ConsistencyProofs::consistency_proof` -> `TileSet::prove_consistency`. `Err(TileError::InconsistentRoot)` returns early before any state mutation or alarm (`Rollback`, `Clash`, `MirrorFork`). (One stale doc comment remains on the trait itself; see Minor 1.)
- **`crates/rpl-tlog/src/seal.rs`:** `SealScanner::scan_tiles` (`seal.rs:1670-1689`) calls `tiles.entries(&head, 0..head.size)?` before `check_genesis` or inspecting any entry, and `tiles.root_at(&head, size)` authenticates against `head.root` and propagates `Err(ScanError::Tile(TileError::InconsistentRoot))` out of `scan_tiles`, dropping the scanner so no `SealAlarm` is returned. `SealScanner::observe` checks inclusion proofs and consistency proofs against `M` before judging any entry.
- **`crates/rpl-publisher`:** Every `prove_extends` (`seal.rs:306, 420, 429, 459, 462, 602`), `scan` (`seal.rs:313, 463, 605`), `entries` (`seal.rs:331, 465`), and `inclusion_proof` (`seal.rs:501`) returns `PublishError::Tiles(e)`, where `InconsistentRoot` and `MalformedBundle` map to `ErrorClass::Transient` (exit 2).
- **`crates/rpl-log-worker`:**
  - `crates/rpl-log-worker/src/seal.rs:303-327` (`log_consistency`): calls `set.root_at(head, sealed.size)` first and maps any `TileError` to `500`; only an authenticated `root != sealed.root` returns `422`. The subsequent `set.consistency_proof(sealed, head)` also maps all `TileError`s to `500`, never `422`.
  - `crates/rpl-log-worker/src/batch_writer.rs:170-172`: `set.leaf_hashes(&cp, range)` authenticates against `cp.root` and fails the callback (stalling safely, never signing a bad receipt batch).

### 3. Liveness and safety trade-off

- **Safety:** Classing `InconsistentRoot` and `MalformedBundle` as `ErrorClass::Transient` (exit 2) is safe. Every `seal_once` and `check_mirror` tile check aborts the run immediately on error before any subsequent `publish`, `fetch_tokens`, `post_seal`, or `post_nudge`. `Run.tiles` is created fresh per invocation, so corrupted bytes are never cached across runs. If a tampered tile hits step 7 (`verify_sealed`) after `POST /seal` succeeded, `M` is not mirrored and the next run's step 4 catches up cleanly once tiles are intact; if it hits floor recovery (`recover`), no nudge or second seal is sent until tiles authenticate.
- **Persistent bad tile:** Should **not** be escalated to `ErrorClass::Safety` (exit 4) inside a single run. Because tiles are unsigned (authenticated only via the signed root) and served with `immutable` cache headers (`crates/rpl-log-worker/src/frontend.rs:602-604`), a persistently corrupted tile on the publisher's HTTP path is cryptographically indistinguishable from a poisoned CDN cache or proxy fault — it is a liveness/availability failure, not proof of log equivocation. Operationally, however, repeated exit-2 runs will stall sealing until `P_mmd` expires, so host schedulers should alert on consecutive exit-2 failures (see Minor 3).

### 4. Comment on the orchestrator's planned `PublishError::TileRead(TileError)` change

**Yes, introducing `PublishError::TileRead(TileError)` (classed `Transient`) and keeping `PublishError::Tiles(TileError)` as `Safety` is the right move**, provided two pitfalls are avoided:

- **Why it is right:**
  - `PublishError` is `#[non_exhaustive]` (`crates/rpl-publisher/src/error.rs:55`), so adding `TileRead(TileError)` is non-breaking.
  - Right now `PublishError::Tiles` is the sole variant whose `ErrorClass` depends on its inner payload (`error.rs:232, 240`). Splitting `TileRead` (`Transient`) from `Tiles` (`Safety`) restores the 1-to-1 invariant between `PublishError` variants and `ErrorClass`, and preserves the 0.1.0 contract that `PublishError::Tiles(_)` is always a safety stop for downstream callers matching on variants.
- **Two pitfalls to avoid in the fix round:**
  1. **Classify by `TileError` variant, not blindly by call site.** Read calls (`set.prove_consistency`, `SealScanner::scan_tiles`, `set.entries`, `tiles.inclusion_proof`) can return both read faults (`InconsistentRoot | MalformedBundle`) and planning/internal bugs (`MissingTile`, `InvalidRange`, `Tlog`). Mapping all errors from read sites directly to `TileRead` would demote planning bugs to `Transient` (infinite exit-2 retries instead of exit-4 stops). Keep a single helper `pub(crate) fn tile_error(e: TileError) -> PublishError` that routes `TileError::InconsistentRoot | TileError::MalformedBundle => PublishError::TileRead(e)` and `_ => PublishError::Tiles(e)`, while keeping planning calls (`consistency_tiles`, `entry_tiles`, `inclusion_tiles`, and the loop guard at `crates/rpl-publisher/src/log.rs:228`) on `PublishError::Tiles`.
  2. **Don't miss `crates/rpl-publisher/src/seal.rs:501`!** Currently `seal.rs:496` and `seal.rs:501` bypass `log::tile_error` and call `.map_err(PublishError::Tiles)?` directly. Under the current branch that still works because `PublishError::class()` inspects the inner `TileError`, but once `Tiles(_)` is unconditionally `Safety`, `seal.rs:501` (`tiles.inclusion_proof(m_cp, index)`) would silently regress to `Safety` on a tampered tile unless routed through `tile_error` (or a `LogClient` method).
  3. Update `crates/rpl-publisher/CHANGELOG.md` (currently says "no type, variant or signature changes") and the test assertions in `tests/tile_auth.rs` and `tests/verification.rs` to match `PublishError::TileRead(...)`.

### 5. API compatibility (default features off)

Verified for both `rpl-tlog` (`default = []`) and `rpl-publisher` (`default = []`):
- `TileSet`, `ClientState`, `WitnessPolicy`, and `pub use rpl_sig` are intact with no breaking changes.
- `TileError` (not `#[non_exhaustive]`) is completely unchanged.
- `TileSet::consistency_proof` keeps its exact signature and results across every branch (delegates directly to `self.prove_consistency(old, new)?.ok_or(TileError::InconsistentRoot)`).
- `TileSet::prove_consistency` is purely additive.
- No feature gates or dependencies changed.

### 6. Tests

The new tests (`crates/rpl-tlog/tests/v0_4_3.rs`, `crates/rpl-publisher/tests/tile_auth.rs`) and updated tests (`crates/rpl-tlog/tests/tiles.rs`, `crates/rpl-publisher/tests/verification.rs`) pin the core fix and would fail under the old mapping (`ConsistencyProofs` returning `Ok(None)` -> `Alarm::Rollback` / `Alarm::Clash`, and `prove_extends` returning `PublishError::Inconsistent`, exit 4). A few edge-case test gaps are listed under Minor 2.

---

## Findings

### Minor

1. **Contradictory trait doc on `ConsistencyProofs::consistency_proof`** — `crates/rpl-tlog/src/client.rs:42-48`
   - `type Error` (lines 38-39) was updated to state that tile authentication failures are `Err`, but lines 42-48 right below it still read: *"A log that can't produce a valid proof is treated as having none: from the client's side the two can't be told apart, and either is the log's fault."* and `# Errors: A transport or storage error.` Downstream implementers of `ConsistencyProofs` or callers populating `ProofCache::insert` (`client.rs:165`) could follow this and map unauthenticated tiles to `Ok(None)`, reintroducing false alarms.
   - **Fix:** Update `ConsistencyProofs::consistency_proof` (lines 42-48) and `ProofCache::insert` (line 165) to state that `Ok(None)` / `None` is only for authenticated non-extension (or an honest source confirming no proof exists), whereas unauthenticated/tampered tiles must be returned as `Err` (and not cached as `None`).

2. **Missing test coverage for secondary paths and edge cases** — `crates/rpl-tlog/tests/v0_4_3.rs:68`, `crates/rpl-tlog/tests/v0_4_3.rs:229-304`, `crates/rpl-publisher/tests/tile_auth.rs`
   - In `crates/rpl-tlog/tests/v0_4_3.rs:68`, none of the size pairs `[(10, 300), (10, 600), (255, 257), (300, 600), (599, 600)]` uses a power-of-2 `old_size` (e.g. `(256, 300)`), which exercises the `f_n == s_n` / `proof_offset = 0` branch of `verify_subtree_consistency_proof` (both tampered-tile and forked-root cases).
   - In `crates/rpl-tlog/tests/v0_4_3.rs:229-304`, `ClientState::gate` over a tampered tile (must return `Err`, not `Gate::Refuse(Alarm::Clash)`), `ClientState::serve` with a smaller checkpoint (`cp.size < latest.size`) over tampered tiles of `latest`, and `ClientState::compare` when a mirror-to-mirror consistency tile is tampered (must return `Err`, not `Alarm::MirrorFork`) are not exercised.
   - In `crates/rpl-publisher/tests/tile_auth.rs` / `tests/verification.rs`, there is no end-to-end publisher test for:
     - a malformed entry bundle (`TileError::MalformedBundle`) being classified `Transient` (exit 2) with nothing mirrored;
     - a tampered tile during step 7 (`verify_sealed`, after `POST /seal` succeeds) aborting before mirroring `M` and recovering via step-4 catch-up on the next run;
     - non-read `TileError`s (`MissingTile`, `InvalidRange`, `Tlog`) staying `ErrorClass::Safety` (exit 4) — especially useful to pin alongside the `PublishError::TileRead` split.
   - **Fix:** Add `(256, 300)` to `v0_4_3.rs:68`, add `gate` / stale-`serve` / mirror-fork tampered-tile assertions to `client_state_alarms_only_on_authenticated_evidence`, and add malformed-bundle, step-7 tampered-tile, and `Tiles` vs `TileRead` class tests to `rpl-publisher/tests/tile_auth.rs`.

3. **Stale doc comments on `seal_once` and persistent-transient operational note** — `crates/rpl-publisher/src/seal.rs:178`, `crates/rpl-publisher/README.md:99`
   - `crates/rpl-publisher/src/seal.rs:178` still states: *"checks that `S` extends `H` (`size(S) ≥ size(H)`, a consistency proof from `S`'s tiles), else stops with a safety error"*. With 0.1.1, a tile read fault stops with `Transient`, not `Safety`.
   - `crates/rpl-publisher/README.md:99` says "nothing; the next run retries" for exit 2. Because tiles are served with `immutable` caching, a persistent tile-authentication failure won't self-heal without operator intervention (e.g. CDN purge / origin check) and will eventually breach `P_mmd`.
   - **Fix:** Qualify `seal.rs:178` to distinguish rollback/authenticated fork (`Safety`) from a tile read fault (`Transient`), and add a brief clause in `README.md:99` noting that persistent exit-2 failures need an operator before `P_mmd` expires.

### Nit

1. **Unbumped version in crate doc** — `crates/rpl-tlog/src/lib.rs:43`
   - Still says `**Status: v0.4.2.**` while `Cargo.toml`, `README.md`, and `CHANGELOG.md` are at `0.4.3`.
   - **Fix:** Update line 43 to `**Status: v0.4.3.**` and note `TileSet::prove_consistency`.

2. **Stale comment in existing test** — `crates/rpl-tlog/tests/tiles.rs:672`
   - Comment still reads *"maps InconsistentRoot -> Ok(None) through ConsistencyProofs"*, describing the pre-0.4.3 mapping.
   - **Fix:** Update to *"returns `Ok(None)` through `ConsistencyProofs` (`TileSet::prove_consistency`)"*.

3. **Doc pointer in `SealScanner::observe`** — `crates/rpl-tlog/src/seal.rs:1453`
   - Points callers to `TileSet::consistency_proof` alongside `TileSet::root_at`. Safe in that specific context (since `root_at` already supplies the authenticated root), but mentioning `TileSet::prove_consistency` keeps guidance consistent across the crate.
   - **Fix:** Optionally update the doc link at `seal.rs:1453` to `TileSet::prove_consistency` (or note why `consistency_proof` is safe after `root_at`).

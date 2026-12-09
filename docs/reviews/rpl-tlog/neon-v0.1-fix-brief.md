# Fix round: rpl-tlog v0.2.0 (your review, triaged)

Thank you for the review: almost every finding holds. You are on branch `fix/v0.2.0`. Implement the
fixes below in `crates/rpl-tlog`, as one or more commits on this branch. Don't touch `SPEC.md` or
`review/azul/`.

## Toolchain (offline, inside this clone)

```
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
export CARGO_HOME=$PWD/.cargo-home
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
cargo fmt --all
RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps
cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog
```

Dependencies are vendored in `review/vendor` (`.cargo/config.toml`). Add no crate that isn't
vendored there. `serde` is vendored, and may be added as an **optional** dependency behind a `serde`
feature.

All five commands must pass at the end. The workspace lints are clippy pedantic with `-D warnings`.

## Decisions on each finding

- **B1 (accept).** `committed_before(cp, deadline, margin_ms)` means: every honest cosigner's clock
  at cosigning was strictly more than `margin_ms` before `deadline`. A `cosignature/v1` timestamp of
  `t` seconds means the clock read in `[t·1000, t·1000 + 999]` ms. So the check is
  `latest_ms + 999 + margin_ms < deadline`, in checked arithmetic, with overflow giving
  `Some(false)`. It stays `None` when there are no cosignatures. Rewrite the doc comment: drop the
  "pass `margin + 1`" advice, because the check is strict now. `margin_ms` is where the caller puts
  `P_clock_skew` (or `Δ_R`).
- **B2 (accept, local workaround).** Don't call Azul's `extract_timestamp_millis` for
  `cosignature/v1`. After a signature verifies (see M1), read the timestamp yourself: the first 8
  bytes of the signature, big-endian `u64` seconds, then `checked_mul(1000)`. On overflow, treat that
  cosignature as invalid and skip it, as M1 does. Keep this in one small, documented function, with
  a test using a crafted huge timestamp. (The orchestrator may report the upstream bug separately;
  don't do it yourself.)
- **B3 (accept).** `gate` takes `&mut self` and records the clash alarm (sticky).
- **B4 (accept, this design):**
  - The persistent pin becomes `mirror_len: u64`, `mirror_head: Option<Checkpoint>` (the last entry
    seen), `mirror_chain: [u8; 32]`, and `mirror_max`.
    - `mirror_chain` is a SHA-256 hash chain over the seen entries' checkpoints: `chain_0 = 32 zero
      bytes`, `chain_{i+1} = SHA-256(chain_i ‖ encode(entry_i))`. `encode` is the C2SP checkpoint
      text of `(origin, size, root)`, or another unambiguous encoding: document it.
    - `sha2` is vendored.
  - `compare` becomes `compare(&mut self, start: u64, entries: &[CosignedCheckpoint], proofs)`.
    `entries` are the mirror's entries from position `start`.
    - **`start == 0`:** recompute the chain over the first `mirror_len` entries and require it to
      equal `mirror_chain` (a full check).
    - **`0 < start ≤ mirror_len`:** require `entries` to cover position `mirror_len − 1`, and that
      entry to equal `mirror_head` (a head-only check). Document that a partial fetch checks only
      the head; the full check (or an authenticated mirror, such as a Git history) covers the rest.
    - **`start > mirror_len`, or entries not reaching the pinned head:** return a caller error, not
      an alarm. Add a small error enum, `CompareError<E> { Proof(E), Range { .. } }` or similar,
      and keep the proof source's error inside it.
    - Fewer entries than pinned (a shortened mirror) or a changed head or chain:
      `Alarm::MirrorRewritten`.
    - Then extend the chain over the new entries, as now, updating `mirror_chain`.
  - Add `ClientState::compare_plan(&self, start, entries) -> Vec<MissingProof>`: the proofs
    `compare` will ask for, computed from sizes alone. The running max is the largest-size entry so
    far: each new entry `m` needs `(m, max)` if `m.size ≤ max.size`, else `(max, m)`; then the
    latest against the final max, in whichever direction applies. Skip pairs that need no proof
    (equal sizes, size 0). Test that filling a `ProofCache` from the plan makes `compare` succeed
    with no `MissingProof`. Add `serve_plan(&self, cp)` the same way.
  - `ClientSnapshot` holds the new fields: no full mirror list.
- **B5 (accept).**
  - Add `TileError` (`MissingTile(TilePath)`, `MalformedBundle`, `InconsistentRoot`,
    `InvalidRange`, `Tlog(TlogError)`).
  - The planners return `Result<Vec<TilePath>, TileError>`.
  - Add `entry_tiles(range, size)`, which covers the bundles and the hash tiles that verify them.
  - Add `TileSet::{contains, get}`.
  - Add a `ConsistencyProofs` impl for a `(TileSet, Checkpoint)` adapter, or for `TileSet` keyed
    by tree. Its error is `TileError::MissingTile`, and `InconsistentRoot` maps to `Ok(None)`.
  - Bodies may stay `todo!()`, but the signatures must be final.
- **B6 (accept):**
  - Move `tlog_cosignature` to `[dependencies]`.
  - Re-export `NoteVerifier`.
  - Store verifiers as `Box<dyn NoteVerifier + Send + Sync>` in your own map, keyed `(name, id)`,
    so `WitnessPolicy: Send + Sync` (add a compile-time assertion test).
  - A witness is a **name**: it may have several keys (rotation, or a future algorithm), and
    counts once. The log may have several keys too.
  - Add `WitnessPolicy::from_vkeys(origin, log_vkeys: &[&str], witness_vkeys: &[&str], k)`.
    - Parse log keys as Ed25519 note verifier keys and witness keys as `cosignature/v1` verifier
      keys. Both parsers exist in the Azul crates.
    - `n` is the number of distinct witness names.
  - Keep the `2k > n` and `k ≤ n` checks, and reject an empty or multi-line origin.
- **B7 (accept).**
  - `open` rejects size 0 with a root other than `EMPTY_HASH` (`MalformedCheckpoint`).
  - `verify_extends` keeps the origin and size checks, then delegates to
    `tlog_core::verify_consistency_proof`. Check that function's behaviour at equal sizes with an
    empty proof; keep a shortcut only if tlog_core rejects that case, and then require
    `old.root == new.root` plus the size-0 rule.
  - `client::extends` applies the same size-0 rule.
- **M1 (accept: k-of-n fault tolerance over strict signed-note).**
  - Don't call `Note::verify`. Verify each signature line individually against the policy's
    verifiers, and skip lines that fail. Unknown keys are ignored.
  - Require at least one valid log signature, and count distinct witness names with at least one
    valid, timed cosignature.
  - Return the skipped lines' key names in `CosignedCheckpoint` (for example
    `invalid_signers()`), so callers can surface a faulty witness.
  - Test it: one corrupted known-witness line among k valid ones still opens; order doesn't
    matter.
- **M2 (accept).**
  - Every mirror entry must have the client's origin. A foreign entry raises a new
    `Alarm::WrongLog { checkpoint }`. Also check origin in `serve` and `gate`.
  - `compare` never returns `Verified` or `Pending` while a sticky alarm exists: it returns
    `CompareVerdict::Alarm(first alarm)`.
  - `checked = true` only when `latest.size > 0`.
  - `MirrorRewritten` also sets `checked` (when `latest.size > 0`).
  - `ClientState` stores its origin, with an `origin()` accessor.
- **M3 (defer).** The median `T_ckpt` and the beacon window come with the O23 work, so the
  even-count rule matches the Lean proof. Leave a `// TODO(O23)` note in `time.rs`.
- **M4 (accept).**
  - Define `rpl-receipt/v1` as a C2SP signed note, signed with the log's key. Its text is
    `rpl-receipt/v1\n<origin>\n<leaf_index>\n<base64 entry_hash>\n<sequenced_at ms>\n<merge_deadline ms>\n`.
  - Implement `Receipt::{to_text, sign(signer), open(bytes, policy) -> Result<Receipt, _>}`, where
    `open` verifies against the policy's log keys, so a `Receipt` is always verified. Use the
    `NoteSigner` trait for signing, with tests using an Ed25519 note signer.
  - Add `Receipt::check_terms(p_mmd_ms, now, skew_ms)`: the submitter checks
    `merge_deadline ≤ sequenced_at + p_mmd` and `|sequenced_at − now| ≤ skew` at issuance.
  - `receipt_status(receipt, cp: &CosignedCheckpoint, inclusion, now)` is `Overdue` only if
    `cp` doesn't include the entry **and** the checkpoint is past the deadline by witness time
    (`latest_cosign_time > merge_deadline`). For an unwitnessed `cp`, it's `Overdue` if
    `now > merge_deadline`, documented as needing `cp` to be the latest mirrored checkpoint.
  - Give `Receipt` `Eq`.
- **M5 (accept).**
  - `serve` takes `now: UnixMillis`. On the first acceptance after a verified state (or from
    genesis), record `unverified_since = now`, and don't reset it on later acceptances. A
    `Verified` compare clears it.
  - `check_overdue(now, bound_ms)` uses it, and it goes into the snapshot.
  - Never push an alarm equal to one already recorded.
- **M6 (accept).**
  - `ClientSnapshot` is `#[non_exhaustive]`, with read accessors (no public fields).
  - Add a `serde` feature with `Serialize`/`Deserialize` for `ClientSnapshot`, `Checkpoint`,
    `Alarm` and `Receipt`. Use a hex or `[u8; 32]` adapter for `Hash`.
  - Add a test under the feature if feasible: `cargo test --offline --features serde`, plus a JSON
    round-trip if `serde_json` is vendored, else a manual check.
- **M7 (accept).** Add tests that kill each of your 13 mutants, plus tests for every new behaviour
  above.
- **Minors.** Accept 1 (`contains`/`get`), 2 (the key includes origin; avoid the duplicate query
  if trivial), 3 (`Eq`; keep `to_vec` if Azul needs it), 4 (`Display` and
  `std::error::Error` for `Alarm`, `Debug` for `WitnessPolicy`, and the accessors), 5 (`u64`
  positions everywhere), 6 (above) and 7 (`MirrorRewritten` sets `checked`; also pin on the
  **note's** checkpoint only, which is intended: cosignature swaps aren't a log fault). Decline 8:
  `memlog` stays public; document it as the reference log for tests and conformance.

## Also

- Keep the module docs and the README-level claims accurate (the lib.rs list of modules, the
  status line, now "API v0.2.0").
- Bump the workspace version to `0.2.0`.
- Run your own mutation spot-check on `client.rs` and `witness.rs` at the end, and list any
  survivors in `review/FIX-REPORT.md`.
- **`review/FIX-REPORT.md`:** per finding, what you did, the commits, the five commands' results,
  and anything you could not do.

Commit the code and `review/FIX-REPORT.md` on `fix/v0.2.0`. Don't commit `review/vendor`,
`.cargo` or `.cargo-home` (they are excluded).

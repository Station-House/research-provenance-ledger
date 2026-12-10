# Review: `rpl-tlog` 0.4.0 (`rust/tlog-api-v0.4` @ `4bca8a3`)

Reviewed `git diff origin/main..4bca8a3` against the brief (`review/BRIEF.md`) and split scope (`review/REPORT.md`), excluding the held D57 work.

## Verification Run

All offline checks passed against the vendored workspace (`cargo --config review/vendor-config.toml ... --offline`):

- `cargo fmt --all --check`: pass
- `cargo test --workspace --all-features --offline`: pass (all tests, including 9 in `tests/v0_4_0.rs`)
- `cargo test -p rpl-tlog --offline`: pass (default features, without `tsa`)
- `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings`: pass
- `cargo clippy -p rpl-tlog --all-targets --offline -- -D warnings`: pass
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline`: pass
- `RUSTDOCFLAGS="-D warnings" cargo doc -p rpl-tlog --all-features --no-deps --offline`: pass
- `cargo build --target wasm32-unknown-unknown` for `rpl-tlog` (default and `--features tsa`), `rpl-sig`, and `rpl-tsa`: pass
- `cargo tree` confirms `rpl-tsa`, `rsa`, `p384`, and `x509-cert` are absent from default `rpl-tlog`, `rpl-log-worker`, and `rpl-ops`, and present only under `rpl-tlog --features tsa`
- `rpl-ops genesis --params crates/rpl-log-worker/genesis.dev.json` reproduces `crates/rpl-log-worker/genesis.dev.bin` byte-for-byte

---

## Blockers

None.

---

## Majors

### M1. `receipt_status_with_leaf` can return a false `Overdue` when `leaf_at_index` proves the receipt's own leaf

- **Location:** `crates/rpl-tlog/src/receipt.rs:775-825` (specifically lines 807–824) and `crates/rpl-tlog/tests/v0_4_0.rs:336-339`
- **Issue:** When a caller inspects a post-deadline seal (`cp.size > receipt.leaf_index`), fetches the actual leaf at `receipt.leaf_index` and its inclusion proof `(actual_leaf, actual_proof)`, and passes `inclusion = None, leaf_at_index = Some((&actual_leaf, &actual_proof))`:
  - Line 807 skips `inclusion` (`None`).
  - Line 810 checks `*leaf != receipt.entry_hash`, which is `false` when the entry **is** included.
  - Lines 814–821 evaluate `T_ckpt - 1 s > merge_deadline + skew_ms` and return **`ReceiptStatus::Overdue`** — a false O9a accusation even though the caller supplied a verified inclusion proof of `receipt.entry_hash` at `receipt.leaf_index` against `cp`.
  - The current test at `tests/v0_4_0.rs:336-339` only checks this before the deadline (`[2_000; 3]`), where it returns `Pending`, and the doc comment (`receipt.rs:775-781`) does not warn that `leaf_at_index` alone never returns `Included`.
- **Concrete fix:** In `crates/rpl-tlog/src/receipt.rs:810-813`, verify `proves(leaf, proof)` first and branch on whether the verified leaf matches `receipt.entry_hash`:
  ```rust
  if let Some((leaf, proof)) = leaf_at_index
      && proves(leaf, proof)
  {
      return if *leaf == receipt.entry_hash {
          ReceiptStatus::Included
      } else {
          ReceiptStatus::Overdue
      };
  }
  ```
  Update `crates/rpl-tlog/tests/v0_4_0.rs:336-339` to expect `ReceiptStatus::Included` (and add a post-deadline case confirming it returns `Included`, not `Overdue`), and document that a verified `leaf_at_index` matching `receipt.entry_hash` returns `Included`. (If keeping `leaf_at_index` strictly replacement-only is deliberate, document loudly on `receipt_status_with_leaf` that `leaf_at_index` never proves inclusion and omitting `inclusion` on a post-deadline seal produces `Overdue` — though returning `Included` is strictly safer against false accusations.)

### M2. Internal workflow jargon leaked into public crate rustdoc

- **Location:** `crates/rpl-tlog/src/time.rs:14`
- **Issue:** Public module documentation contains internal review/workflow terminology:
  ```rust
  //!   `t_{⌊(m−1)/2⌋}` of the sorted times `t_0 ≤ … ≤ t_{m−1}` (*the orchestrator's reading*, to be
  //!   pinned by O23's Lean proof, which follows).
  ```
  "the orchestrator's reading" is internal process jargon from the development workflow, not a term in the public RPL specification.
- **Concrete fix:** Remove `*the orchestrator's reading*, ` so lines 13–15 read:
  ```rust
  //! - **`T_ckpt`** ([`checkpoint_time`]) is the median: the **lower middle** element
  //!   `t_{⌊(m−1)/2⌋}` of the sorted times `t_0 ≤ … ≤ t_{m−1}` (to be pinned by O23's Lean proof,
  //!   which follows).
  ```

---

## Minors

### m1. Stale reference to retired `genesis-v1.txt` in `composite.rs` docs

- **Location:** `crates/rpl-tlog/src/composite.rs:12`
- **Issue:** Still says `(and genesis-v1.txt a genesis encoding with its pin)`, while `genesis-v1.txt` was removed and replaced by `genesis-v2.txt` on this branch.
- **Concrete fix:** Update `genesis-v1.txt` to `genesis-v2.txt` on line 12.

### m2. Ephemeral branch name in permanent release changelog

- **Location:** `crates/rpl-tlog/CHANGELOG.md:80-81`
- **Issue:** References the working branch `rust/tlog-d57-window` in the `0.4.0` changelog entry. If that branch is later removed or renamed, the released changelog contains a dead reference.
- **Concrete fix:** Drop the parenthetical `(the earlier window design is kept for reference on the branch rust/tlog-d57-window)` from `CHANGELOG.md:80-81`.

### m3. `latest_time` relies on implementor sort invariant instead of `.max()`

- **Location:** `crates/rpl-tlog/src/time.rs:90-92`
- **Issue:** `latest_time` calls `cp.attestation_times_ms().last().copied()`, relying on every `AttestedTimes` impl returning a sorted vector. (`CosignedCheckpoint` does sort today, and `checkpoint_time` defensively re-sorts via `lower_median`.) If a future D57 impl forgot to sort, `latest_time` would silently return the wrong value and could undermine `committed_before`'s safety bound.
- **Concrete fix:** Change line 91 to `cp.attestation_times_ms().into_iter().max()`.

### m4. `AttestedTimes` functions require `Sized`, preventing `&dyn AttestedTimes`

- **Location:** `crates/rpl-tlog/src/time.rs:84,90,110` and `crates/rpl-tlog/src/receipt.rs:757,785`
- **Issue:** `AttestedTimes` is dyn-compatible, but `checkpoint_time`, `latest_time`, `committed_before`, `receipt_status`, and `receipt_status_with_leaf` take `cp: &impl AttestedTimes` (implicitly `Sized`). Once D57 adds a TSA-attested seal type, callers holding `&dyn AttestedTimes` across a phase cutover cannot pass it directly.
- **Concrete fix:** Relax the bound to `cp: &(impl AttestedTimes + ?Sized)` on those five functions (source-compatible for all call sites).

### m5. Clarify unattested replacement behavior in `receipt_status_with_leaf` docs

- **Location:** `crates/rpl-tlog/src/receipt.rs:775-781`
- **Issue:** `receipt_status`'s warning (`receipt.rs:739-743`) says that for an unattested checkpoint (`k = 0`), `Overdue` means only `now > merge_deadline + skew_ms`. In `receipt_status_with_leaf`, a verified replacement at `receipt.leaf_index` returns `Overdue` before the deadline check — even on an unattested checkpoint. That is cryptographically valid (the log itself signed both the kind-2 receipt and the kind-1 checkpoint committing a different leaf at the same index), so the doc should note that replacement is already proved by the log's own signatures regardless of attestation.
- **Concrete fix:** Add one sentence to `receipt_status_with_leaf`'s doc explaining that a verified replacement returns `Overdue` immediately (even before `merge_deadline` or on an unattested log-signed checkpoint, because the log's own kind-1 and kind-2 signatures prove the contradiction).

### m6. Redundant `k` loop in O23 exhaustive property test and missing boundary test cases

- **Location:** `crates/rpl-tlog/tests/v0_4_0.rs:89-95,194-232`
- **Issue:**
  1. In `lower_median_lies_between_honest_times` (`v0_4_0.rs:213-231`), `lower_median(&times)` depends only on `(m, f)`, not `k`. Looping `for k in 1..=m` re-runs identical `(m, f)` cases up to `m` times (e.g., `m = 7, f = 0` runs 7 times = 114,688 identical checks), inflating `checked` without adding coverage. (The underlying property test itself is sound: faulty values cover `{0, 5}` outside honest `{1..=4}`, which by order-statistic monotonicity covers the worst-case adversarial placements for all `2f < k ≤ m`.)
  2. `genesis_v2_pins` tests 65 authorities rejected (`v0_4_0.rs:90-94`), but does not test the exact accepted boundary of 64 authorities (`MAX_TSAS`) or `from_bytes` rejecting 65 authorities.
- **Concrete fix:**
  1. Loop `for m in 1..=7` and `for f in 0..=(m - 1) / 2` (equivalent to `∃ k ∈ 1..=m` with `2f < k ≤ m`), optionally also asserting a counterexample exists when `2f == m` (e.g., `m = 2, f = 1`, honest `[2]`, faulty `[0]`), and adjust the `checked` assertion accordingly.
  2. Add a check in `genesis_v2_pins` that 64 authorities round-trip through `Genesis::new` and `Genesis::from_bytes`.

---

## Area-by-Area Audit Notes

1. **Genesis v2 encoding & validation (`crates/rpl-tlog/src/genesis.rs`, `crates/rpl-ops/src/params.rs`):**
   - `GENESIS_FORMAT = 2`; format 1 (`0x01`) is rejected immediately as `UnsupportedFormat(1)` before size/allocation work (`genesis.rs:560-568`).
   - Strict decoding enforces `MAX_ENTRY_LEN` before allocating, bounds pre-allocation by `r.rest.len() / MIN_TSA_WIRE`, rejects pin count `0` or `> 4` as `Malformed`, rejects trailing bytes, and verifies canonical round-trip equality (`genesis.bytes != bytes`).
   - Global pin uniqueness within one authority and across authorities is enforced via a single `BTreeSet<[u8; 32]>` in `validate_policy` (`genesis.rs:385-402`), shared by `Genesis::new`, `Genesis::from_bytes`, and `WitnessPolicy::from_parts`.
   - `MAX_TSA_PINS = 4` and `MAX_TSAS = 64` are enforced and compile-time asserted against `rpl_tsa::limits` under `#[cfg(feature = "tsa")]` (`genesis.rs:105-109`).
   - Stable pin vector in `tests/vectors/genesis-v2.txt` (`dac8cc4b...5f70ffe`, with `tsa-0` carrying two pins); `genesis-v1.txt` removed; `entry-receipt-v1.txt` and `genesis.dev.bin` regenerated cleanly.

2. **Median correctness (`crates/rpl-tlog/src/time.rs`):**
   - `lower_median` computes `sorted[(m - 1) / 2]` for `m ≥ 1` and `None` for `m == 0`, giving the lower middle for even `m` and exact middle for odd `m`.
   - `checkpoint_time`, `latest_time`, and `committed_before` all return `None` when there are no attestations.
   - Arithmetic is overflow-safe and exact: `committed_before` uses `checked_add` (`Some(false)` on overflow); `receipt_status_with_leaf` uses `u128::from(t.saturating_sub(1000)) > u128::from(merge_deadline) + u128::from(skew_ms)` (clamping `t < 1000` to `0` is exact since the RHS is non-negative); `local_overdue_alarm` widens both operands to `u128`.

3. **`receipt_status` & `receipt_status_with_leaf` (`crates/rpl-tlog/src/receipt.rs`):**
   - Exact boundary `T_ckpt == merge_deadline + skew_ms + 1_000` yields `Pending`, and crossing it yields `Overdue`.
   - Binding check (`receipt.binding != *cp.attested_binding() || receipt.origin() != head.origin`) rejects checkpoints of any other log/binding before inclusion, replacement, or deadline checks.
   - Inclusion proofs longer than `MAX_PROOF_LEN` (64) are rejected before `to_vec()` on both `inclusion` and `leaf_at_index`.
   - Replacement verifies inclusion of the differing leaf at `receipt.leaf_index` against `head.size` and `head.root` (cannot be triggered falsely by unverified claims or another index), subject to **M1** above.
   - Unattested fallback is loudly documented as the local stall alarm and non-evidence, with `local_overdue_alarm` factored out.

4. **Sealing of `AttestedTimes` (`crates/rpl-tlog/src/time.rs`):**
   - Sealed via private `mod sealed { pub trait Sealed {} }` supertrait; downstream crates cannot name `Sealed`, implement `AttestedTimes`, or construct/deserialize a `CosignedCheckpoint` (all fields private, no `Deserialize`, only constructed by `WitnessPolicy::open`).

5. **API, semver, and `tsa` feature split:**
   - Every breaking change in `0.4.0` is documented in `CHANGELOG.md` with migration steps, including the O9a median behavior change.
   - `WitnessPolicy::from_parts(..., &[], 0, BootstrapPhase::Unattested)` compiles and behaves identically (verified by `from_parts_with_no_authorities_still_compiles`).
   - `tsa = ["dep:rpl-tsa"]` is default-off, avoids an implicit `rpl-tsa` feature, keeps heavy crypto crates out of default/worker/ops dependency trees, and asserts constant parity with `rpl-tsa` at compile time.

6. **Public-repo hygiene:**
   - No local paths, scratchpad paths, or private names in any committed file or commit message on `origin/main..4bca8a3`; all commits carry the expected `Co-Authored-By` trailer.
   - One public-doc leakage (**M2**) and two minor doc cleanups (**m1**, **m2**) noted above.

---

## Verdict

**Approve with minor/major fixes before merge/release.** The cryptography, genesis v2 wire format and validation, median math, arithmetic, trait sealing, and `tsa` feature split are all sound and well-tested; there are no blockers. Fix **M1** (prevent a verified `leaf_at_index` matching `receipt.entry_hash` from falling through to a false `Overdue`) and **M2** (remove internal `*the orchestrator's reading*` phrasing from public rustdoc) — and ideally **m1–m6** — before merging.

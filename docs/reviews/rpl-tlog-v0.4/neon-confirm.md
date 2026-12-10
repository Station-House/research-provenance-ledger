# Confirmation: `rpl-tlog` 0.4.0 (`rust/tlog-api-v0.4` @ `68db2c9`)

Confirmed both the dropped `tsa` feature (`cf96f57`) and fix round 1 (`cf96f57..68db2c9`) against `review/REVIEW.md` and `review/FIX-REPORT.md`.

## Verification Run

All offline checks passed (`cargo --config review/vendor-config.toml ... --offline`):

- `cargo fmt --all --check`: pass
- `cargo test --workspace --all-features --offline`: pass
- `cargo test -p rpl-tlog --test v0_4_0 --offline`: pass (10/10 tests)
- `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings`: pass
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline`: pass
- `cargo build --target wasm32-unknown-unknown -p rpl-tlog -p rpl-sig -p rpl-tsa --offline`: pass

## Confirmation of Changes

### 1. Dropped `tsa` feature (`cf96f57`)

- `crates/rpl-tlog/Cargo.toml`: `rpl-tsa = { path = "../rpl-tsa", version = "0.1.0" }` is now an unconditional dependency; `[features]` contains only `default = []` and `serde = ["dep:serde"]`.
- `crates/rpl-tlog/src/lib.rs`: `pub use rpl_tsa;` is unconditional, and crate docs no longer mention a `tsa` feature.
- `crates/rpl-tlog/src/genesis.rs`: `MAX_TSA_PINS` and `MAX_TSAS` are bound directly to `rpl_tsa::limits::MAX_PINS_PER_AUTHORITY` and `rpl_tsa::limits::MAX_AUTHORITIES` (eliminating any drift risk), and `impl rpl_tsa::PinnedAuthority for TimestampAuthority` is unconditional.
- `crates/rpl-tlog/CHANGELOG.md`, `README.md`, and `crates/rpl-log-worker/README.md`: accurately document `rpl-tsa` as a plain dependency and note the Worker's transitive `RustCrypto` crates (`rsa`, `p384`, `x509-cert`, `der`). No stale `feature = "tsa"` references remain in `crates/` or `README.md`.
- `wasm32-unknown-unknown` builds continue to pass cleanly.

### 2. Fix Round (`cf96f57..68db2c9`)

- **M1 (`8a9a760`) — Confirmed resolved:**
  In `crates/rpl-tlog/src/receipt.rs:790-825`, `receipt_status_with_leaf` checks binding/origin first (`receipt.binding != *cp.attested_binding() || receipt.origin() != head.origin`), then evaluates `proves(leaf, proof)` which enforces `receipt.leaf_index < head.size`, `proof.len() <= MAX_PROOF_LEN` (64, checked before `proof.to_vec()`), and `verify_inclusion_proof(..., head.size, head.root, receipt.leaf_index, *leaf).is_ok()`. Only after `proves` succeeds does the `leaf_at_index` branch return `Included` (when `*leaf == receipt.entry_hash`) or `Overdue` (otherwise). The new `Included` branch performs the exact same inclusion check as `inclusion` against `cp` at `receipt.leaf_index` and cannot be fooled. Covered for both pre-deadline and post-deadline seals in `tests/v0_4_0.rs:357-372`.
- **M2 (`267dce1`) — Confirmed resolved:**
  `crates/rpl-tlog/src/time.rs:14` now reads `(SPEC §7.2; to be pinned by O23's Lean proof, which follows)`. Grep across `crates/` and `README.md` finds no remaining internal workflow jargon.
- **m1 (`267dce1`) — Confirmed resolved:**
  `crates/rpl-tlog/src/composite.rs:12` updated from `genesis-v1.txt` to `genesis-v2.txt`.
- **m2 (`267dce1`) — Confirmed resolved:**
  `crates/rpl-tlog/CHANGELOG.md:79-82` no longer references the working branch `rust/tlog-d57-window`.
- **m3 (`09bfe57`) — Confirmed resolved:**
  `crates/rpl-tlog/src/time.rs:90-93` uses `cp.attestation_times_ms().into_iter().max()`.
- **m4 (`09bfe57`) — Confirmed resolved, sealing intact:**
  `checkpoint_time`, `latest_time`, `committed_before`, `receipt_status`, and `receipt_status_with_leaf` now take `cp: &(impl AttestedTimes + ?Sized)`. This does **not** weaken sealing: `AttestedTimes: sealed::Sealed` still requires `sealed::Sealed` (in private `mod sealed`), which only `CosignedCheckpoint` implements inside `rpl-tlog`. A downstream crate cannot implement `Sealed` for any sized or unsized type, nor coerce any unverified type to `&dyn AttestedTimes`. Exercised via `&dyn AttestedTimes` in `tests/v0_4_0.rs:390-394` and documented in `CHANGELOG.md`.
- **m5 (`8a9a760`) — Confirmed resolved:**
  Documented on `receipt_status_with_leaf` (`receipt.rs:783-785`) and in `CHANGELOG.md:68-72`, and verified by `replacement_on_an_unattested_checkpoint` (`tests/v0_4_0.rs:453-496`).
- **m6 (`68db2c9`) — Confirmed resolved:**
  `lower_median_lies_between_honest_times` (`tests/v0_4_0.rs:231-251`) loops over `(m, f)` with `f <= (m - 1) / 2` and asserts the `2f = m` sharpness counterexample `lower_median(&[2, 0]) == Some(0)`. `genesis_v2_pins` (`tests/v0_4_0.rs:89-115`) verifies 64 authorities round-trip through `Genesis::new` and `Genesis::from_bytes`, and 65 are rejected by both `Genesis::new` and `Genesis::from_bytes`.

## Blockers

None.

## Minors

None.

## Verdict

**Approve.** All findings (M1, M2, m1–m6) are cleanly resolved with no regressions, the unconditional `rpl-tsa` dependency change is consistent across code, manifests, docs, and wasm32 builds, and all offline workspace checks pass. Ready to merge/tag `rpl-tlog` 0.4.0.

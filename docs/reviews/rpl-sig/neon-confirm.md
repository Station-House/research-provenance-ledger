# Confirmation: `crates/rpl-sig` (Post Fix Round)

Confirmed against commits `c639e83`, `9f2a87f`, `9939570`, and `1bea1b5`, taking into account the project rulings (Code 1 for both logs, Codes 2 and 3 reserved with Code 3 as hot-signer fallback; `RustCrypto` as the only shipped backend).

## Commands Run (Offline)

All requested checks and feature-matrix checks passed inside the sandbox (including compiling and running the `aws-lc-rs` differential tests):

- `cargo test --offline -p rpl-sig`: **passed** — 12 unit/KAT/differential tests (including `differential_tests::ml_dsa_87_agrees_with_aws_lc`, `differential_tests::composite_accepts_an_aws_lc_ml_dsa_half`, `tests::verify_after_sign_catches_faults`, `tests::signing_key_is_small_and_zeroizes`, `backend::rustcrypto_ml_dsa::tests::z_norm_boundary`), 20 integration tests (`tests/composite.rs`), 3 property tests (`tests/properties.rs`), 1 doctest.
- `cargo clippy --offline -p rpl-sig --all-targets --all-features -- -D warnings`: **clean**.
- `cargo build --offline -p rpl-sig --target wasm32-unknown-unknown`: **clean** (zero `std`, `getrandom`, or `aws-lc-rs` in normal dependencies).
- `cargo check --offline -p rpl-sig --example bench --target wasm32-wasip1`: **clean** (no `aws-lc-rs` pulled in).
- Feature matrix:
  - `--no-default-features --features rustcrypto-ml-dsa,rustcrypto-slh-dsa`: `cargo check --all-targets` and `cargo clippy --all-targets -- -D warnings` **clean**; tests compile (see N1 below).
  - `--no-default-features`, `--no-default-features --features rustcrypto-ml-dsa`, and `--no-default-features --features rustcrypto-slh-dsa`: each fails cleanly with only the expected `compile_error!` diagnostic(s) and zero cascading resolution errors.
- `cargo tree --offline -p rpl-sig -e normal -f "{p} {f}"` (native and `wasm32-unknown-unknown`): confirms `sha2 v0.11.0 zeroize`, `hmac v0.13.0 zeroize`, `digest v0.11.3 ...zeroize`, `block-buffer v0.12.2 zeroize`, `ml-dsa v0.1.3 alloc,rand_core,zeroize`, `slh-dsa v0.2.0 zeroize`, and zero `aws-lc-rs` or `getrandom`.

---

## Status of Prior Findings

### Majors (M1–M5)

| ID | Status | Evidence (`file:line`) |
|---|---|---|
| **M1** | **Resolved** | `crates/rpl-sig/src/lib.rs:255-257, 273` (`Error::FaultDetected`), `549-599` (`sign`, `sign_deterministic`, `checked`), `617-621, 650-665` (fault-injection test). Both `sign` and `sign_deterministic` verify every newly produced signature with strict `verify`, zeroize `sig` on failure, and return `Err(Error::FaultDetected)`. |
| **M2** | **Resolved** | `crates/rpl-sig/Cargo.toml:20, 31-34` enables `sha2/zeroize` and `hmac/zeroize` under `rustcrypto-slh-dsa` (confirmed active in `cargo tree -e normal`). `crates/rpl-sig/src/backend/rustcrypto_ml_dsa.rs:19-22, 38` boxes `ExpandedSigningKey<P87>` in `MlKey` (`lib.rs:670-675` asserts `size_of::<SigningKey>() < 1024`). `crates/rpl-sig/src/backend/mod.rs:49, 121` and `lib.rs:410, 611` enforce `: ZeroizeOnDrop` bounds on both backend `SigningKey` types. Upstream transient-buffer gaps are documented in `lib.rs:72-80` and `crates/rpl-sig/README.md:61-66`. (See N2–N3 for minor residual notes.) |
| **M3** | **Resolved** | `crates/rpl-sig/src/lib.rs:38-52` and `crates/rpl-sig/README.md:47-57` explicitly document EUF-CMA (not SUF-CMA) under hedged signing with the `a₁‖b₂` / `a₂‖b₁` mix-and-match example, standalone and cross-code key separation (noting Codes 1 and 3 share key lengths), and caller-provided `ctx` domain separation. |
| **M4** | **Resolved** | `crates/rpl-sig/Cargo.toml:14-20` splits features per primitive (`rustcrypto-ml-dsa`, `rustcrypto-slh-dsa`, with `rustcrypto` enabling both). `crates/rpl-sig/src/backend/mod.rs:9-36` separates the backend modules and documents the additive precedence design. `backend/mod.rs:80-87` and `backend/rustcrypto_ml_dsa.rs:86-102` move expanded-key KAT signing to `#[cfg(test)] fn kat_sign_expanded`, decoupling `MlDsa87::SigningKey` from expanded-key import. `.github/workflows/rust.yml:24-25` adds CI clippy with `--all-features`. |
| **M5** | **Resolved** | `crates/rpl-sig/Cargo.toml:25-30, 35-36` pins `slh-dsa = "=0.2.0"` with rationale and adds `typenum`. `crates/rpl-sig/src/backend/rustcrypto_slh_dsa.rs:20-26, 43` adds compile-time `LENGTHS_MATCH` assertions checking `2*N == VkLen`, `4*N == SkLen`, and `SIG_LEN == SigLen` before `slh_keygen_internal`. Documented in `crates/rpl-sig/README.md:139-143`. |

### Minors (m1–m7)

| ID | Status | Evidence (`file:line`) |
|---|---|---|
| **m1** | **Resolved** | `crates/rpl-sig/src/backend/rustcrypto_ml_dsa.rs:26-30, 72-84` runs `decode_signature_strict(sig)` (decode + re-encode check) before `VerifyingKey::<P87>::decode(&pk_enc)` expands `A_hat`. |
| **m2** | **Resolved** | `crates/rpl-sig/src/lib.rs:61-66, 497-499` and `crates/rpl-sig/README.md:72-77` document `from_bytes` derivation latency (~10–15 ms native, 42–60 ms wasm), trusted-storage-only usage, and key reuse. |
| **m3** | **Declined (agree)** | `crates/rpl-sig/src/backend/rustcrypto_ml_dsa.rs:39-41`. Verified against `review/vendor/ml-dsa-0.1.3/src/signing.rs:122-127, 184-209`: `ml_dsa::SigningKey` exposes no public context-bearing signing method (`sign_deterministic(msg, ctx)` and `sign_randomized(msg, ctx, rng)` exist only on `ExpandedSigningKey`), and `SigningKey::expanded_key()` is `#[doc(hidden)]`. Avoiding a second SemVer-exempt `#[doc(hidden)]` dependency (which would force an exact pin on `ml-dsa` and impede security patch updates) is the right trade-off for ~0.07 ms of one-time keygen cost. |
| **m4** | **Resolved** | `crates/rpl-sig/src/backend/rustcrypto_ml_dsa.rs:105-140` (`z_norm_boundary`) pins `‖z‖∞ < γ₁ − β` on both signs (`γ₁ − β`, `γ₁ − β − 1`, `−(γ₁ − β)`, `−(γ₁ − β − 1)`, `γ₁`). `kat/extract.py:30-34, 42-46`, `kat/ml-dsa-87-sigver.txt` (adds `tcId=64` with 255-byte context and `tcId=72` with empty context), and `kat/slh-dsa-siggen.txt` (adds empty-context `tcId=182` for `-192s` and `tcId=2` for `-128f`) fill the vector gaps. `src/kat_tests.rs:226-286` asserts per-parameter-set coverage for keyGen, sigGen (`deterministic`, `hedged`, `empty context`), and sigVer (`valid`, `invalid`). `tests/properties.rs:88-102` adds a proptest pairing a valid ML-DSA half with arbitrary SLH-DSA bytes. |
| **m5** | **Resolved** | Upstream `ml-dsa 0.1.3` rejection-loop branching is documented as an upstream limitation in `crates/rpl-sig/README.md:67-68`, matching the review's recommendation (no local workaround). |
| **m6** | **Resolved** | `crates/rpl-sig/examples/bench.rs:20-21, 27-41, 63-64, 66-89` adds `n / 5 + 1` warm-up runs, fixes the message-hashing comment (1× ML-DSA + 2× SLH-DSA), benchmarks `from_bytes`, pre-generates `n` distinct `(msg, sig)` pairs with `black_box`ed inputs for `verify`, and measures checked `sign`. `crates/rpl-sig/README.md:176-220` updates all three benchmark tables and notes SHA-512 on Code 2, SHA-2/HMAC zeroization cost, verify-after-sign cost, and desktop-vs-Cloudflare-Worker CPU/accounting caveats. |
| **m7** | **Resolved** | `Zeroizing::new(...)` guards in `backend/rustcrypto_ml_dsa.rs:36` and `backend/rustcrypto_slh_dsa.rs:59`; `#[non_exhaustive]` on `Error` in `lib.rs:237`; `# Security` section on `SigningKey::from_seeds` in `lib.rs:428-432`. |

### Not Resolved

None. (m3 was properly declined for a sound API/SemVer reason.)

---

## Regression Review of New Code

1. **Fault check (`FaultDetected`, `lib.rs:549-599, 617-621, 650-665`):** Sound, no regressions. Both signing paths pass through `self.checked`, which runs full strict `verify` against `self.public.bytes`, zeroizes `sig` before dropping on failure, and returns `Err(Error::FaultDetected)`. The `INJECT_FAULT` hook is strictly `#[cfg(test)]`, thread-local (safe under parallel test execution), cleared before assertions, and exercises bit flips at both ends of both halves across all 3 codes and both modes.
2. **Boxed expanded key (`MlKey`, `backend/rustcrypto_ml_dsa.rs:19-22, 38`):** Sound, no regressions. `SigningKey` is now small (`< 1024` bytes, tested at `lib.rs:674`), so moves of `SigningKey` across stack frames or into async state never copy the ~46 KiB expanded polynomials, and dropping `MlKey` drops the `Box` and runs `ExpandedSigningKey::drop` (zeroizing all secret polynomials and seeds). See minor residual observations N2 and N3 below.
3. **Additive features & `--no-default-features` (`Cargo.toml:14-20`, `backend/mod.rs:9-36`):** Sound, no regressions. Every valid feature combination (`default`, `--all-features`, `--no-default-features --features rustcrypto-ml-dsa,rustcrypto-slh-dsa`) compiles cleanly and passes clippy `-D warnings`. `--no-default-features` and single-primitive subsets (`rustcrypto-ml-dsa` alone, `rustcrypto-slh-dsa` alone) fail cleanly with only the targeted `compile_error!` message(s) and no cascading name-resolution errors—sane for a composite crate that cannot function without both primitives. See minor test-gating nit N1 below.
4. **Constant-time `PK.root` compare (`lib.rs:504-517`):** Sound, no regressions. Length is validated upfront (`bytes.len() == 32 + 4*n`), both `key.public.bytes[ML_PK_LEN..]` and `&slh[2 * n..]` are guaranteed `2*n` bytes (`PK.seed ‖ PK.root`), comparison uses `subtle::ConstantTimeEq::ct_eq` (`subtle = "2.6"`, `default-features = false`), and on mismatch `key` drops immediately and zeroizes via `ZeroizeOnDrop`.
5. **Documented custody re-derivation and expanded-key reuse (`lib.rs:61-70, 412-413, 497-499`, `README.md:70-80`):** Clear and accurate—distinguishes free `public_key()` reads from `from_bytes` custody re-derivation, documents the keygen cost, and advises constructing and reusing `SigningKey`.
6. **`aws-lc-rs` differential test and gating (`Cargo.toml:52-53`, `lib.rs:119-120`, `src/differential_tests.rs:1-85`):** Sound, no regressions, and **verified live in the sandbox**. `aws-lc-rs = "1.19"` is strictly under `[target.'cfg(not(target_arch = "wasm32"))'.dev-dependencies]` and `differential_tests` under `#[cfg(all(test, not(target_arch = "wasm32")))]`. Confirmed via `cargo tree` and wasm builds (`wasm32-unknown-unknown` lib, `wasm32-wasip1` bench) that `aws-lc-rs` is absent from both shipped dependencies and wasm32 targets. The 24-case cross-check (identical keygen from `xi`, bidirectional deterministic/hedged verification, bit-flip rejection, non-empty context rejection, and composite signature with an AWS-LC ML-DSA half) is well-structured and passes. (Minor future-proofing note: `not(target_family = "wasm")` would also cover `wasm64` if ever targeted.)

---

## New Findings (Non-Blocking Nits)

- **N1 (`crates/rpl-sig/tests/composite.rs:81`):** `composite_is_the_concatenation_of_pure_fips_signatures` is gated on `#[cfg(feature = "rustcrypto")]` rather than `#[cfg(all(feature = "rustcrypto-ml-dsa", feature = "rustcrypto-slh-dsa"))]`, so running tests with `--no-default-features --features rustcrypto-ml-dsa,rustcrypto-slh-dsa` silently skips that test (19 instead of 20 integration tests).
- **N2 (`crates/rpl-sig/src/backend/rustcrypto_ml_dsa.rs:38`):** Because `ExpandedSigningKey::from_seed(&seed)` returns a ~47 KiB value by value (`ml-dsa-0.1.3/src/signing.rs:301-304`), `Box::new(ExpandedSigningKey::<P87>::from_seed(&seed))` still materializes one transient ~47 KiB copy on `keygen`'s stack before moving it into the `Box` (unavoidable in safe Rust with `unsafe_code = forbid` and `ml-dsa`'s public API). Subsequent moves of `SigningKey` never copy it; `lib.rs:78-80` could optionally clarify that the keygen transient includes this initial expanded-key stack copy rather than only seed copies.
- **N3 (`crates/rpl-sig/src/backend/rustcrypto_ml_dsa.rs:22`):** `impl ZeroizeOnDrop for MlKey {}` is a manual marker impl (because `zeroize` implements `ZeroizeOnDrop` for `Box<[T]>` but not `Box<T>`), and `lib.rs:673` checks `MlKey: ZeroizeOnDrop` rather than `ExpandedSigningKey<P87>: ZeroizeOnDrop`. A one-line compile-time assertion that `ExpandedSigningKey<P87>: ZeroizeOnDrop` inside `rustcrypto_ml_dsa.rs` would guarantee `ml-dsa/zeroize` cannot be accidentally dropped without failing compilation.

---

## Verdict

**Approve.**

All five Majors (M1–M5) and all actionable Minors (m1–m2, m4–m7) are cleanly resolved, m3 was declined for a valid API/SemVer reason, the consensus-engine additions and `aws-lc-rs` differential test are sound with no regressions, and all offline test, clippy, wasm32, and feature-matrix checks pass. The three new observations (N1–N3) are minor polish items and do not block merge or deployment.

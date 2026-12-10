# Cryptographic Review: `crates/rpl-sig`

## Scope & Verification

Reviewed `crates/rpl-sig` (alongside vendored `review/vendor/ml-dsa-0.1.3`, `review/vendor/slh-dsa-0.2.0`, `review/vendor/module-lattice-0.2.6`, `review/vendor/sha2-0.11.0`, `review/vendor/hmac-0.13.0`, and `review/vendor/shake-0.1.0`) as the shared cryptographic trusted base for two transparency logs and a dependent consensus engine.

All requested checks pass cleanly:
- `cargo test --offline -p rpl-sig`: 7 unit/KAT tests, 20 composite tests, 2 proptests, 1 doctest — **all passed**.
- `cargo clippy --offline -p rpl-sig --all-targets -- -D warnings`: **clean**.
- `cargo build --offline -p rpl-sig --target wasm32-unknown-unknown`: **clean** (zero `std` or `getrandom` in the normal dependency graph).

---

## Blockers

None. Core FIPS 204 / FIPS 205 conformance (pure signing with `0x00 || len(ctx) || ctx || M`, deterministic and hedged modes, parameter sets, exact concatenation), strict verification (exact lengths, `HintBitUnpack`, `‖z‖∞ < γ₁ − β`, decode-and-re-encode canonicality guard, both halves required), and panic-freedom on untrusted inputs in `verify` and `PublicKey::from_bytes` are sound.

---

## Majors

### M1. No verify-after-sign fault countermeasure on `sign` / `sign_deterministic`

- **Location:** `crates/rpl-sig/src/lib.rs:474-508`
- **Concrete scenario:** A long-lived transparency log signer or consensus validator experiences a transient hardware/memory fault (ECC error, Rowhammer, voltage/clock glitch) during `SigningKey::sign` or `SigningKey::sign_deterministic`.
  - In **SLH-DSA**, a single fault during hypertree signing (`ht_sign`) can cause a WOTS+ keypair at an intermediate layer to sign a corrupted child root; releasing the faulty signature enables grafting-trees forgery attacks (Castelnovi–Martinelli–Prest) that can compromise the SLH-DSA key from as few as one faulty signature.
  - In **deterministic ML-DSA** (`sign_deterministic`), a single fault during signing (e.g., corrupting `c`, `y`, `A·y`, or skipping a check) paired with a valid signature on the same `(M, ctx)` reveals linear equations on `(s1, s2)` and enables full secret-key recovery.
  - Currently `sign` and `sign_deterministic` return `out` directly without checking that the produced signature verifies under `self.public`.
- **Fix:** Verify the produced signature before returning it in both `SigningKey::sign` and `SigningKey::sign_deterministic` (zeroizing/discarding `out` and returning `Err(Error::SigningFailed)` if verification fails). Using the benchmark numbers in `crates/rpl-sig/README.md`, full composite verify-after-sign costs only **+0.25%** for Code 1 (`0.16 ms` vs `63.42 ms`), **+0.16%** for Code 2 (`0.21 ms` vs `127.82 ms`), and **~9%** for Code 3 (`0.29 ms` vs `3.24 ms`)—and even less for Code 3 if `SigningKey` caches the decoded ML-DSA `VerifyingKey` (avoiding re-expanding `A_hat`).

### M2. Zeroization gaps: `sha2/zeroize` disabled, ~46 KiB unboxed `ExpandedSigningKey` copied across stack frames, and unchecked `ZeroizeOnDrop` contract

- **Location:**
  - `crates/rpl-sig/Cargo.toml:20-25` (and `review/vendor/slh-dsa-0.2.0/Cargo.toml:45-48`, `review/vendor/sha2-0.11.0/src/block_api.rs:91-101, 210-219`, `review/vendor/hmac-0.13.0/src/block_api.rs:53-69`)
  - `crates/rpl-sig/src/backend/rustcrypto.rs:21-29` (and `crates/rpl-sig/src/lib.rs:354-360, 395-406, 431-444`)
  - `crates/rpl-sig/src/backend/mod.rs:33, 99` and `crates/rpl-sig/src/lib.rs:519-520`
  - Upstream transient buffers: `review/vendor/ml-dsa-0.1.3/src/signing.rs:65, 333-374, 406` and `review/vendor/slh-dsa-0.2.0/src/wots.rs:95, 124`, `fors.rs:153, 175`
- **Concrete scenario:**
  1. **`sha2/zeroize` is never enabled:** `slh-dsa`'s `zeroize` feature only enables `dep:zeroize` and `hybrid-array/zeroize`—it omits `sha2/zeroize` and `hmac/zeroize`. As a result, `Sha256VarCore` and `Sha512VarCore` do not zeroize their internal hash state on drop (`sha2-0.11.0/src/block_api.rs:91, 210`), leaving intermediate SHA-256/SHA-512 states containing `SK.seed` (from `prf_sk`) and the HMAC ipad/opad keyed states of `SK.prf` (from `prf_msg`) in memory after signing and keygen.
  2. **~46.4 KiB `SigningKey` moved by value across stack frames:** `RustCryptoMlDsa87::SigningKey` is `ml_dsa::ExpandedSigningKey<MlDsa87>` directly (not boxed and not `ml_dsa::SigningKey`, which uses `MaybeBox`). Because `s1`, `s2`, `t0`, `s1_hat`, `s2_hat`, and `t0_hat` are all inline arrays, `size_of::<ExpandedSigningKey<MlDsa87>>()` is **47,296 bytes (~46.2 KiB)**. Returning `(sk, pk)` from `Ml::keygen` -> `SigningKey::from_seeds` -> `from_bytes` / `generate` moves ~46 KiB of secret polynomials across stack frames by value, leaving unzeroized copies of `s1`, `s2`, `t0`, `K`, `xi`, `SK.seed`, and `SK.prf` in dead stack slots—and risking stack overflows on constrained stacks (e.g., 128 KiB musl threads or nested async futures holding `SigningKey`).
  3. **Unenforced `ZeroizeOnDrop` bound:** `crates/rpl-sig/src/lib.rs:520` writes `impl ZeroizeOnDrop for SigningKey {}` without bounding `MlDsa87::SigningKey: ZeroizeOnDrop` or `SlhDsa::SigningKey: ZeroizeOnDrop` (`backend/mod.rs:33, 99`). Adding a future backend (such as `libcrux-ml-dsa`, whose signing key wrapper may not implement `ZeroizeOnDrop` by default) would silently violate `SigningKey`'s documented zeroization guarantee while still compiling.
  4. **Upstream transient secrets (residual risk):** `ml-dsa 0.1.3` does not zeroize stack locals `rhop` (`signing.rs:65`), `rnd` (`signing.rs:406`), `rhopp`, `y`, `cs1`, `cs2`, `r0`, `ct0`, or rejected `z` (`signing.rs:333-374`)—leaking `y` or `rhopp` directly yields `s1`. Similarly, `slh-dsa 0.2.0` leaves per-chain WOTS+/FORS secret values and `hmac`'s `get_der_key` buffer (`hmac-0.13.0/src/block_api.rs:54`) unzeroized on the stack.
- **Fix:**
  1. Add optional `sha2 = { version = "0.11", default-features = false, features = ["zeroize"], optional = true }` (and `hmac` if desired) under the `rustcrypto` feature in `crates/rpl-sig/Cargo.toml` so Cargo feature unification enables `sha2/zeroize` immediately; report the missing propagation upstream to `slh-dsa`.
  2. Box the ML-DSA signing key (`alloc::boxed::Box<ExpandedSigningKey<P87>>`, or use `ml_dsa::SigningKey<P87>` in production code with a separate test-only expanded-key helper) so `rpl_sig::SigningKey` is ~200 B instead of ~46.4 KiB and secret polynomials are never copied across stack frames on move.
  3. Add `: ZeroizeOnDrop` trait bounds to `MlDsa87::SigningKey` and `SlhDsa::SigningKey` in `crates/rpl-sig/src/backend/mod.rs:33, 99` (and `impl ZeroizeOnDrop for SlhKey {}`).
  4. Document the upstream transient-buffer zeroization limitations (and track upstream fixes in `ml-dsa`/`slh-dsa`/`hmac`).

### M3. Composite construction caveats: non-SUF-CMA under hedged signing and cross-code / standalone component-key separation

- **Location:** `crates/rpl-sig/src/lib.rs:10-37, 232-272, 468-508` (and `crates/rpl-sig/README.md:12-33`)
- **Concrete scenario:**
  1. **Mix-and-match breaks SUF-CMA (strong unforgeability):** Because `sig = sig_ml || sig_slh` signs `(M, ctx)` independently in each half, if a signer ever runs hedged `SigningKey::sign` twice on the same `(M, ctx)` (e.g., on retry after a network timeout or crash recovery) producing `ml_1 || slh_1` and `ml_2 || slh_2`, an unauthenticated attacker can combine them into two **brand-new valid composite signatures** `ml_1 || slh_2` and `ml_2 || slh_1` for the same `(pk, M, ctx)`. While individual component encodings are non-malleable, the composite itself is **EUF-CMA only, not SUF-CMA**. Any transparency log or consensus protocol that hashes signatures into unique IDs, deduplicates by signature bytes, or assumes strong unforgeability is vulnerable to signature malleability.
  2. **No built-in composite domain separator (stripping & cross-code ML-DSA reuse):** Because `rpl-sig` passes `(M, ctx)` directly to both primitives without binding `alg.code()` or a composite label, component keys reused in a standalone ML-DSA-87 or SLH-DSA verifier (with the same `ctx`) allow trivial signature stripping. Furthermore, Codes 1 and 3 share the same public-key length (`2624 B`) and secret-key length (`96 B`); if a caller derives Code 1 and Code 3 keys from the same `xi` seed, the ML-DSA-87 half is cross-valid across both codes (weakening algorithm-substitution resistance if SLH-DSA were ever broken).
- **Fix:**
  - Since the wire construction is fixed across both logs: explicitly document in `crates/rpl-sig/src/lib.rs` and `README.md` that:
    1. The composite is **EUF-CMA, not SUF-CMA** under hedged signing (two hedged signatures over the same `(M, ctx)` yield four valid combinations); protocols requiring unique signature bytes must either not rely on signature-byte uniqueness or use `sign_deterministic` (paired with M1's verify-after-sign).
    2. Composite keys **must never** be shared with standalone ML-DSA-87 / SLH-DSA verifiers or across algorithm codes, and callers **should** include their protocol name and composite algorithm code in `ctx` (or `M`).
  - If both logs are ever willing to revise the construction (v2): binding `alg.code()` (or a fixed composite domain prefix) into `ctx` prevents cross-code and standalone stripping at the primitive layer, and tying both halves to a shared per-signature randomizer (or signing `sig_ml` inside the SLH-DSA input) would achieve SUF-CMA.

### M4. Backend feature design is not drop-in for `libcrux` (breaks Cargo feature additivity and couples both primitives)

- **Location:** `crates/rpl-sig/Cargo.toml:13-16` and `crates/rpl-sig/src/backend/mod.rs:14-21`
- **Concrete scenario:** `Cargo.toml:15` requires *"Exactly one backend must be enabled"*, and `backend/mod.rs:17-21` aliases `Ml` and `Slh` directly under `#[cfg(feature = "rustcrypto")]` with a `compile_error!` when disabled.
  1. When a second backend feature (e.g., `libcrux`) is added and two crates in the same workspace depend on `rpl-sig`—one with default features (`rustcrypto`) and one with `default-features = false, features = ["libcrux"]`—Cargo **unifies** features and enables both, causing a duplicate-import / mutual-exclusion compile failure (and breaking `cargo test --all-features` and `docs.rs`).
  2. `libcrux` provides a formally verified ML-DSA-87 crate (`libcrux-ml-dsa`) independently of SLH-DSA; coupling `Ml` and `Slh` under one monolithic backend feature prevents swapping in `libcrux-ml-dsa` while retaining `rustcrypto` for SLH-DSA.
  3. Additionally, `MlDsa87::kat_signing_key_from_expanded` (`backend/mod.rs:64-65`) ties the `SigningKey` associated type to expanded-key import, which already forced `rustcrypto.rs` to use unboxed `ExpandedSigningKey` instead of `ml_dsa::SigningKey`, and would block any seed-only backend.
- **Fix:**
  - Split backend selection per primitive (or define additive override semantics where e.g. `libcrux-mldsa` takes precedence over the default `rustcrypto` ML-DSA backend when both features are unified, so `--all-features` compiles cleanly and ML-DSA can switch to `libcrux` independently of SLH-DSA).
  - Move expanded-key KAT signing into a separate `#[cfg(test)]` method (e.g., `kat_sign_expanded(...)` on `MlDsa87`) rather than forcing `Self::SigningKey` to be constructible from an expanded key.

### M5. Dependency on SemVer-exempt `#[doc(hidden)] slh_keygen_internal` under a caret requirement

- **Location:** `crates/rpl-sig/src/backend/rustcrypto.rs:110-114`, `crates/rpl-sig/Cargo.toml:23`, and `review/vendor/slh-dsa-0.2.0/src/signing_key.rs:129-139`
- **Concrete scenario:** `RustCryptoSlhDsa::keygen` calls `slh_dsa::SigningKey::slh_keygen_internal`, which is explicitly marked `#[doc(hidden)]` with the comment *"Published for KAT validation purposes but not intended for general use"* and panics if any slice length != `P::N`. Because `Cargo.toml:23` specifies `slh-dsa = "0.2.0"` (`^0.2.0`), any patch/minor release `slh-dsa 0.2.x` can remove, rename, feature-gate (mirroring `ml-dsa`'s `TODO` to feature-gate `sign_internal`), or alter the signature of `slh_keygen_internal` without violating SemVer—silently breaking builds for downstream consumers (including the dependent consensus engine) whenever their `Cargo.lock` updates.
- **Fix:**
  - Short term: open/track an upstream issue/PR in `RustCrypto/signatures` to stabilize a public, length-checked `from_seeds` constructor on `slh_dsa::SigningKey`; document the SemVer fragility clearly and ensure CI tests against unlocked/updated `slh-dsa` versions (or pin `=0.2.0` if version-unification risk is acceptable for this two-repo ecosystem).
  - Also add compile-time assertions in `crates/rpl-sig/src/backend/rustcrypto.rs` verifying `P::N == <P::Set as slh_dsa::HashSuite>::N::USIZE` (or via `VerifyingKeyLen::VkLen / 2`) so the slice-length guard before `slh_keygen_internal` can never drift from `slh-dsa`'s panicking `Array::clone_from_slice`.

---

## Minors

### m1. `Ml::verify` expands `A_hat` (56 SHAKE128 polynomials) before validating the signature encoding

- **Location:** `crates/rpl-sig/src/backend/rustcrypto.rs:58-75`
- **Concrete scenario:** An attacker floods `verify` with garbage signatures of the right length (e.g., malformed hints or out-of-range `z`). Because `VerifyingKey::<P87>::decode(&pk_enc)` runs at line 61—expanding the entire 8×7 NTT matrix `A_hat`, computing `t1_2d_hat`, and hashing `tr`—before `Signature::<P87>::decode(&sig_enc)` at line 68, every trivially malformed signature incurs most of the cost of a full ML-DSA verification.
- **Fix:** Decode and re-encode-check `sig_enc` (`Signature::<P87>::decode` + `sigma.encode() != sig_enc`) **before** calling `VerifyingKey::<P87>::decode(&pk_enc)`. (For repeated verifications under the same key, consider also letting `PublicKey` cache the decoded ML-DSA verifying key.)

### m2. `SigningKey::from_bytes` runs full SLH-DSA key generation before rejecting invalid bytes; latency and trust boundary undocumented

- **Location:** `crates/rpl-sig/src/lib.rs:431-444`
- **Concrete scenario:** While rederiving and checking `PK.root` is cryptographically sound (it rejects corrupted `PK.root` and catches loading a Code 1 secret key as Code 3), feeding untrusted 96 B / 128 B input to `SigningKey::from_bytes` forces full SLH-DSA key derivation (~8.5–12.9 ms native, ~41–57 ms in V8 wasm for `-128s`/`-192s`) before returning `Err(Error::InconsistentSecretKey)`. Similarly, calling `from_bytes` per request in a Cloudflare Worker adds 41–57 ms of CPU overhead on top of signing.
- **Fix:** Document in `SigningKey::from_bytes` that it executes full key derivation (~10 ms native / ~50 ms wasm for `-s` codes), must only be called on trusted secret-key storage (never untrusted network input), and should be cached across signatures rather than invoked per request.

### m3. `RustCryptoMlDsa87::keygen` computes the ML-DSA public key twice

- **Location:** `crates/rpl-sig/src/backend/rustcrypto.rs:23-29` (and `review/vendor/ml-dsa-0.1.3/src/signing.rs:57-94, 301-304, 576-584`)
- **Concrete scenario:** `ExpandedSigningKey::from_seed(&seed)` constructs a full `ml_dsa::SigningKey` (which computes `t = A_hat * s1_hat + s2`, `power2round`, and `VerifyingKey::encode_internal`), clones the 47 KiB `expanded_key`, drops the `SigningKey` (discarding the encoded public key), and then `rustcrypto.rs:27` calls `sk.verifying_key().encode()` which recomputes `A_hat * s1_hat + s2`, `power2round`, and `encode` a second time.
- **Fix:** Construct `ml_dsa::SigningKey::<P87>::from_seed(&seed)` once, extract `pk` via `kp.as_ref().encode()` (which returns the already-computed `VerifyingKey`), and keep `kp` (or its boxed expanded key).

### m4. ACVP KAT and property-test coverage gaps

- **Location:** `crates/rpl-sig/src/kat_tests.rs:116-136, 226-251`, `crates/rpl-sig/kat/ml-dsa-87-sigver.txt`, `crates/rpl-sig/kat/slh-dsa-siggen.txt`, `crates/rpl-sig/tests/properties.rs:57-75`
- **Concrete scenario:**
  1. `ml-dsa-87-sigver.txt` has 5 vectors, none of which exercises the `‖z‖∞ >= γ₁ − β` rejection boundary (even `tcId=61` "modified signature - z" has `max |z_i| = 523,952 < 524,168`), empty context, 255-byte context, or modified context; `tests/composite.rs` also does not explicitly test a `‖z‖∞ == γ₁ − β` boundary signature.
  2. `slh-dsa-siggen.txt` has no empty-context (`ctx = ""`) vector for `SLH-DSA-SHA2-192s` or `SLH-DSA-SHA2-128f`.
  3. `slh_dsa_keygen`, `slh_dsa_siggen`, and `slh_dsa_sigver` (`kat_tests.rs:226-251`) assert only a global `pass > 0 && fail > 0` across all sets rather than asserting each of the 3 parameter sets was covered (for keyGen, det+hedged sigGen, and pass+fail sigVer).
  4. `verify_never_panics_on_arbitrary_input` (`tests/properties.rs:57-75`) fills the entire composite signature with random bytes, so `Ml::verify` rejects almost 100% of cases at `Hint::bit_unpack` and `Slh::verify` is practically never reached by the proptest.
- **Fix:** Add an explicit `‖z‖∞ >= γ₁ − β` negative test in `tests/composite.rs` (and pull the corresponding ACVP vector plus empty/max-context vectors in `kat/extract.py`); assert per-parameter-set coverage counts in `kat_tests.rs`; and add a proptest case that pairs a valid ML-DSA half with arbitrary SLH-DSA bytes so `Slh::verify` is genuinely fuzz-tested.

### m5. Minor constant-time imperfections inherited from `ml-dsa 0.1.3`

- **Location:** `review/vendor/ml-dsa-0.1.3/src/signing.rs:356-368`, `review/vendor/ml-dsa-0.1.3/src/hint.rs:82-87`
- **Concrete scenario:** While `ml-dsa 0.1.3` and `module-lattice 0.2.6` implement constant-time NTT/Montgomery arithmetic, `Decompose`, `div_rem`, `infinity_norm`, and `use_hint` properly (and `slh-dsa 0.2.0` operates on public indices/chain lengths over SHA-2), `ml-dsa`'s rejection loop uses short-circuit `||` on `z.infinity_norm() >= GAMMA1_MINUS_BETA || r0.infinity_norm() >= GAMMA2_MINUS_BETA` and `ct0.infinity_norm() >= Gamma2 || h.hamming_weight() > Omega`, and `Hint::hamming_weight` branches on hint bits via `.filter(|x| **x).count()` before knowing whether the attempt will be accepted. Under a fine-grained local timing/cache attacker, this leaks *which* bound caused a rejected attempt (and on rejected attempts, `h` depends on secrets `s2, t0`).
- **Fix:** No local workaround in `rpl-sig` without modifying `ml-dsa`; track upstream improvements in `RustCrypto/signatures` (evaluating both norms with bitwise `|` before branching and counting hint weight branchlessly with `usize::from(*x)`).

### m6. Benchmark methodology flaws and inaccurate caveats

- **Location:** `crates/rpl-sig/examples/bench.rs:14-15, 19-29, 46-54` and `crates/rpl-sig/README.md:112-152`
- **Concrete scenario:**
  1. **No warmup runs:** `time()` times from iteration 0, capturing cold CPU frequency ramp and V8 Liftoff->TurboFan JIT tier-up in the measurements (visibly inflating max latencies by 1.7×–2.2× in `README.md:123, 132-134`, e.g., V8 Code 1 verify `0.59 (0.56-1.31)` and native Code 1 keygen `8.49 (8.43-14.37)`).
  2. **Biased `verify` loop and ineffective `black_box`:** `verify` is timed 25 times on the exact same single `(pk, sig)` with non-`black_box`ed inputs, while `std::hint::black_box(f())` wraps `()` (a ZST no-op). Reusing one signature keeps it hot in L1 and trains branch predictors on one fixed WOTS+/FORS/XMSS path and one WOTS+ nibble-sum distribution rather than sampling across distinct signatures.
  3. **Inaccurate comment about message hashing:** `bench.rs:14-15` claims *"neither changes the timings much, as both schemes hash the message once"*. In fact, SLH-DSA signing hashes `M` **twice** (`PRF_msg` + `H_msg` in `slh-dsa-0.2.0/src/signing_key.rs:160-162`), so composite signing hashes `M` **three times** (1× SHAKE256 + 2× SHA-256/512) and verifying hashes `M` twice. For 1 KiB checkpoints this is negligible, but the comment is wrong and matters for multi-MiB messages.
  4. **Missing caveats for README numbers:** `README.md:118` mentions only SHA-256 hardware instructions (Code 2 / `192s` also uses SHA-512 instructions for `h`/`t`/`h_msg`/`prf_msg`); `README.md` omits `SigningKey::from_bytes` timings (important for Cloudflare Workers isolate startup); and Apple M5 Ultra single-core V8 timings will typically be materially faster than Cloudflare Worker server CPUs (making Code 1's 309 ms and Code 2's 536 ms wasm signing even tighter against Worker CPU limits).
- **Fix:** Add warmup runs before timing in `bench.rs`; pre-generate `n` distinct `(msg, sig)` pairs (or cycle across a pool) and `black_box` the inputs to `verify`; fix the `bench.rs:14-15` comment; benchmark `SigningKey::from_bytes`; and expand the `README.md` caveats to note SHA-512 on Code 2, `from_bytes` cost, and M5-Ultra-vs-Worker CPU differences.

### m7. Hygiene & API polish (`Zeroizing` guards, `#[non_exhaustive]`, `from_seeds` doc warning)

- **Location:** `crates/rpl-sig/src/backend/rustcrypto.rs:24-26, 122-125`, `crates/rpl-sig/src/lib.rs:101, 186, 363-381`
- **Concrete scenario:**
  1. `rustcrypto.rs:24-26` (`seed.zeroize()`) and `rustcrypto.rs:122-125` (`bytes.zeroize()`) rely on manual zeroization after calls that could theoretically unwind on OOM; wrapping both in `Zeroizing::new(...)` guarantees cleanup on unwind.
  2. `Error` (`lib.rs:186`) is not `#[non_exhaustive]`, so adding a new error variant later will break downstream exhaustive `match` expressions in the two dependent repos.
  3. `SigningKey::from_seeds` (`lib.rs:363-381`) does not warn callers that `xi`, `slh_sk_seed`, and `slh_sk_prf` must be uniformly random or KDF-derived secrets (and never low-entropy or reused across codes).
- **Fix:** Use `Zeroizing::new(...)` in `rustcrypto.rs:24, 122`; mark `Error` as `#[non_exhaustive]`; and add a `# Security` warning to `SigningKey::from_seeds`.

---

## Summary by Review Area

| # | Area | Assessment |
|---|---|---|
| 1 | **FIPS 204 & 205 correctness** | Pure signing (`0x00 \|\| len(ctx) \|\| ctx \|\| M`), deterministic/hedged modes, parameter sets, and exact concatenation match FIPS 204/205. ACVP KATs pass for all 4 primitives/parameter sets; minor coverage gaps noted in **m4**. |
| 2 | **Strictness & malleability** | Individual ML-DSA-87 and SLH-DSA encodings are non-malleable (strict lengths, `HintBitUnpack`, `‖z‖∞ < γ₁ − β`, decode+re-encode guard, both halves required). Composite is EUF-CMA, **not SUF-CMA** under repeated hedged signing, and relies on caller `ctx` / key separation (**M3**). |
| 3 | **Secret keys** | Seed form + `from_bytes` rederiving and checking `PK.root` is cryptographically sound (prevents corrupted `PK.root` and Code 1/3 confusion). Risks in `#[doc(hidden)] slh_keygen_internal` (**M5**) and zeroization / 46 KiB stack copies / `sha2/zeroize` (**M2**). |
| 4 | **Panics & DoS** | No panics or unbounded allocations on untrusted input in `verify` or `PublicKey::from_bytes`. `Ml::verify` should validate signature encoding before expanding `A_hat` (**m1**); `SigningKey::from_bytes` is expensive (~10 ms native / ~50 ms wasm) and must not take untrusted input (**m2**). |
| 5 | **Side channels & faults** | Verify-after-sign is missing and should be added (**M1**). Constant-time arithmetic is largely inherited cleanly from `ml-dsa 0.1.3`/`module-lattice 0.2.6` and `slh-dsa 0.2.0`, with minor upstream rejection-branching gaps (**m5**). |
| 6 | **`no_std`, wasm & features** | True `no_std + alloc`, zero `std` or `getrandom` in normal deps on native or `wasm32-unknown-unknown`. Backend feature design is **not** drop-in for `libcrux` due to mutually-exclusive features and coupled ML/SLH selection (**M4**). |
| 7 | **Benchmarks** | Useful directional numbers with an honest Workers caveat, but missing warmup, biased single-signature `verify` loop, inaccurate message-hash comment, and missing `from_bytes` timing (**m6**). |

---

## Verdict

**Approve with changes (address Majors before production deployment as the shared trusted base).**

The core cryptographic implementation and FIPS 204/205 verification logic are clean, minimal, and free of blockers. Before deploying `rpl-sig` to protect long-lived transparency-log and consensus signing keys, address the five Majors—especially **M1** (verify-after-sign fault countermeasure), **M2** (`sha2/zeroize`, boxing `ExpandedSigningKey`, and `: ZeroizeOnDrop` trait bounds), and **M3** (explicitly documenting EUF-CMA-only / key-separation / `ctx` domain-separation requirements for both logs), followed by **M4** (additive, per-primitive backend features) and **M5** (`slh_keygen_internal` SemVer hardening).

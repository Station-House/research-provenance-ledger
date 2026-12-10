# Review: `crates/rpl-sig`, the composite post-quantum signature primitive

`rpl-sig` will be the **trusted base** of two transparency logs (this ledger and a consensus engine that depends on it). Review it as a cryptographic library. The FIPS 204 and FIPS 205 crates are in `review/vendor/ml-dsa-0.1.3` and `review/vendor/slh-dsa-0.2.0`.

**The construction (agreed between the two logs; review it, but changes need both sides):**
- codes 1/2/3 = ML-DSA-87 + SLH-DSA-SHA2-128s / 192s / 128f;
- `pk = pk_mldsa ‖ pk_slh`;
- `sig = ML-DSA-87.Sign(sk1, M, ctx) ‖ SLH-DSA.Sign(sk2, M, ctx)`, pure (no pre-hash) with the FIPS context string;
- verify: exact lengths, strict decoding, BOTH halves must verify.

## Check
1. **Correctness against FIPS 204 and 205.** Are pure signing with a context and the domain-separator prefix done as the standards require? Check how the crate calls the backends (`sign` with ctx, deterministic and hedged), and that the composite is exactly the concatenation. Are the ACVP known-answer tests used correctly? Do they cover keyGen, sigGen and sigVer for every parameter set?
2. **Strictness and malleability.** Can any signature or public-key encoding verify in two different byte forms? Check the ML-DSA hint checks, the decode-and-re-encode guard, the trailing bytes, and the lengths. Can either half be stripped, swapped or reused across codes or contexts?
3. **Secret keys.** The secret-key encoding is the seed form: `ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`, rather than FIPS 204's expanded key.
   - Is `from_bytes` rederiving and checking `PK.root` sound?
   - SLH-DSA seed keygen uses `#[doc(hidden)] slh_keygen_internal`: assess the risk.
   - Zeroization gaps.
4. **Panics and DoS.** Can any untrusted input make `verify`, `PublicKey::from_bytes` or `SigningKey::from_bytes` panic, allocate unboundedly, or run very slowly?
5. **Side channels and faults.** Should signing verify-after-sign, as a fault countermeasure against SLH-DSA (and ML-DSA) fault attacks? Is constant-time behaviour inherited correctly?
6. **`no_std`, wasm and features.** Is there any hidden `std` or `getrandom` use? Is the backend abstraction really drop-in for a libcrux backend?
7. **The benchmarks** in `crates/rpl-sig/README.md`. Are the methodology and the stated caveats sound?

Run: `export PATH=/opt/homebrew/opt/rustup/bin:$PATH CARGO_HOME=$PWD/.cargo-home; cargo test --offline -p rpl-sig; cargo clippy --offline -p rpl-sig --all-targets -- -D warnings; cargo build --offline -p rpl-sig --target wasm32-unknown-unknown`.

## Output
Write `review/REVIEW.md`: blockers, majors and minors, each with file and line, a concrete scenario and a fix; then a verdict. Commit only that file.

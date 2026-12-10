# rpl-sig

A strict composite post-quantum signature: **ML-DSA-87** (FIPS 204) together with **SLH-DSA**
(FIPS 205). A composite signature is valid only if **both** halves verify, under the same message
and context string. The crate provides this one primitive and nothing else; callers define the
message `M` and the context string `ctx`.

It is part of the trusted base of the Research Provenance Ledger's transparency log and of a
consensus engine that depends on this crate, so it is kept minimal: `no_std` + `alloc`,
`unsafe_code = forbid`, no randomness of its own, and it builds for `wasm32-unknown-unknown`.
Minimum Rust version: 1.87 (checked: the crate builds, its tests pass and its wasm32 build
succeeds on 1.87.0).

## Decisions

- **Code 1 (ML-DSA-87 + SLH-DSA-SHA2-128s) is the code both logs use.** Codes 2 and 3 stay
  implemented but reserved. Code 3 is the per-key fallback for signers too busy for code 1's
  signing time.
- **Backend:** `RustCrypto`'s `ml-dsa` (at least 0.1.3) and `slh-dsa` are the only backend
  shipped, in both logs, and their advisories (CVEs) are monitored. The internal backend traits
  stay, so a later swap needs no API change.

## Construction

| Code | Composite | Public key | Signature | Secret key |
|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 2592 + 32 = 2624 B | 4627 + 7856 = 12483 B | 32 + 64 = 96 B |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s (reserved) | 2592 + 48 = 2640 B | 4627 + 16224 = 20851 B | 32 + 96 = 128 B |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f (reserved) | 2592 + 32 = 2624 B | 4627 + 17088 = 21715 B | 32 + 64 = 96 B |

- **Public key:** `pk_mldsa87 ‖ pk_slh`: FIPS 204 `pkEncode`, then `PK.seed ‖ PK.root`.
- **Signature:** `ML-DSA-87.Sign(sk1, M, ctx) ‖ SLH-DSA.Sign(sk2, M, ctx)`: *pure* FIPS 204
  §5.2 and FIPS 205 §10.2 signing of the caller's message bytes with the caller's context
  string. There is **no pre-hash**: both schemes hash `M` internally with randomisation, and a
  pre-hash would cap the composite at the pre-hash's collision resistance.
- **Secret key:** `ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`: the 32-byte ML-DSA key-generation
  seed `ξ` (FIPS 204 Algorithm 6; the expanded key is rederived from it), then the FIPS 205 §9.1
  SLH-DSA secret key. Decoding rederives both halves and rejects a `PK.root` that doesn't match
  (compared in constant time).
- **Context string:** at most 255 bytes; longer is an error, when signing and when verifying.
- **Verification:** exact public-key and signature lengths for the code; strict decoding (the
  ML-DSA signature must pass every `sigDecode` / `HintBitUnpack` check and re-encode to the same
  bytes, checked before the public key is expanded; every SLH-DSA byte string of the right
  length is a valid encoding); then both halves must verify under the same `M` and `ctx`. It
  never panics on untrusted input.

## Security properties, and what callers must do

- **EUF-CMA, not SUF-CMA.** The halves sign `(M, ctx)` independently, so two hedged signatures
  `a₁ ‖ b₁` and `a₂ ‖ b₂` over the same `(M, ctx)` also yield the valid `a₁ ‖ b₂` and `a₂ ‖ b₁`.
  Nobody can sign a new message, but a message's signature bytes are not unique: don't identify,
  deduplicate or hash signed objects by signature bytes, or sign with `sign_deterministic`.
- **Key separation.** Never use a component key on its own (as a standalone ML-DSA-87 or SLH-DSA
  key), and never use the same seeds under two codes. Codes 1 and 3 share key lengths, so the
  code must travel with the key.
- **Domain separation.** The crate adds no label of its own; callers separate their uses through
  `ctx` (for example protocol, purpose and algorithm code). Both logs do.
- **Verify after sign.** `sign` and `sign_deterministic` verify every new signature with the same
  strict `verify` and return `Error::FaultDetected` rather than release one that doesn't verify (a
  faulty SLH-DSA or deterministic ML-DSA signature can leak the key). It costs one verification.
- **Zeroization.** A `SigningKey` zeroizes its secret material on drop: the ML-DSA seed and
  expanded key (boxed, so moves never copy it), the SLH-DSA key, and the SHA-2 / HMAC states that
  process `SK.seed` and `SK.prf` (their `zeroize` features are enabled here, at about 17 % of
  native signing time and 2 to 3 % in wasm). Not covered: transient values inside `ml-dsa` and
  `slh-dsa` while signing (ML-DSA's mask `y`, per-chain WOTS+ / FORS secrets), which those crates
  don't zeroize.
- **Side channels.** Constant-time behaviour is that of the two crates. `ml-dsa`'s rejection loop
  branches on which bound rejected an attempt (an upstream matter).

## Keys: cost, reuse and custody

- **A `SigningKey` is the expanded signer.** Constructing one (`from_bytes`, `from_seeds`,
  `generate`) runs both key generations: for code 1 about 10 ms natively and 42 ms in wasm on V8.
  The key keeps both expanded halves, so construct it once and reuse it for every signature;
  rebuilding it per signature would add that cost to each one.
- **`from_bytes` is for trusted storage only.** It rederives both halves before it can reject
  anything, so never feed it untrusted input.
- **Custody check.** `public_key()` is a stored value, free to read. To check that stored
  secret-key bytes belong to a registered public key, rebuild the key with `from_bytes` and
  compare `key.public_key()` with the registered `PublicKey`; it costs one construction.

## API

```rust
pub enum Algorithm { MlDsa87SlhDsaSha2_128s, MlDsa87SlhDsaSha2_192s, MlDsa87SlhDsaSha2_128f }
impl Algorithm {
    pub const ALL: [Self; 3];
    pub const fn code(self) -> u16;
    pub const fn slh_dsa_n(self) -> usize;
    pub const fn public_key_len(self) -> usize;
    pub const fn signature_len(self) -> usize;
    pub const fn secret_key_len(self) -> usize;
}
impl TryFrom<u16> for Algorithm { type Error = Error; }

pub fn verify(alg: Algorithm, public_key: &[u8], msg: &[u8], ctx: &[u8], signature: &[u8])
    -> Result<(), Error>;

impl PublicKey {
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error>;
    pub fn algorithm(&self) -> Algorithm;
    pub fn as_bytes(&self) -> &[u8];
    pub fn verify(&self, msg: &[u8], ctx: &[u8], signature: &[u8]) -> Result<(), Error>;
}

impl SigningKey { // ZeroizeOnDrop
    pub fn from_seeds(alg: Algorithm, xi: &[u8; 32], slh_sk_seed: &[u8], slh_sk_prf: &[u8],
        slh_pk_seed: &[u8]) -> Result<Self, Error>;
    pub fn generate<R: CryptoRng + ?Sized>(alg: Algorithm, rng: &mut R) -> Self;
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error>;
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;
    pub fn algorithm(&self) -> Algorithm;
    pub fn public_key(&self) -> &PublicKey;
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], ctx: &[u8], rng: &mut R)
        -> Result<Vec<u8>, Error>;
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error>;
}

#[non_exhaustive]
pub enum Error {
    UnknownAlgorithm, ContextTooLong, PublicKeyLength, SignatureLength, SecretKeyLength,
    SeedLength, InconsistentSecretKey, SigningFailed, FaultDetected, InvalidSignature,
}
```

`sign` is the hedged variant of both schemes: ML-DSA's 32-byte `rnd`, then SLH-DSA's `n`-byte
`addrnd`, are drawn from the caller's `rand_core::CryptoRng` (re-exported as
`rpl_sig::rand_core`). `sign_deterministic` uses the deterministic variants (FIPS 204's
`rnd = {0}^32`, FIPS 205's `opt_rand = PK.seed`).

## Backends

The two primitives sit behind internal traits (`MlDsa87`, `SlhDsa<P>`), one additive feature per
backend and primitive; if several backends of one primitive are enabled, a fixed precedence order
picks one, so every feature combination compiles. The default, `rustcrypto`, is:

- `rustcrypto-ml-dsa`: [`ml-dsa`](https://crates.io/crates/ml-dsa) ≥ 0.1.3 (versions before 0.1.2
  are affected by CVE-2026-24850), features `alloc`, `rand_core`, `zeroize`;
- `rustcrypto-slh-dsa`: [`slh-dsa`](https://crates.io/crates/slh-dsa) **=0.2.0**, feature
  `zeroize`, plus `sha2` and `hmac` with `zeroize`. The pin is exact because seed-based key
  generation uses `slh_keygen_internal`, which the crate marks `#[doc(hidden)]` and so keeps
  outside its SemVer promise; the ACVP keyGen known-answer tests guard it, and a compile-time
  check ties this crate's SLH-DSA lengths to the crate's.

## Tests

- **Known-answer tests** ([`kat/`](kat/), 840 KB): test cases vendored verbatim from the
  [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
  `internalProjection.json` files: ML-DSA-87 keyGen, sigGen (external interface, pure;
  deterministic and hedged) and sigVer (including empty and 255-byte contexts); SLH-DSA-SHA2-128s,
  -192s and -128f keyGen, sigGen (deterministic, hedged and empty-context for each set) and
  sigVer (valid and invalid for each set). [`kat/extract.py`](kat/extract.py) regenerates them.
  They run against the backend traits, so every backend is held to them.
- **Differential test** (native only): the ML-DSA-87 backend against AWS-LC (`aws-lc-rs`, a
  dev-dependency only): the same public key from the same seed, each library verifying the
  other's signatures, both rejecting the same tampered ones, and a composite signature with
  AWS-LC's ML-DSA half.
- **Construction:** a composite signature is byte-for-byte the concatenation of the two pure FIPS
  signatures computed directly with the RustCrypto crates; pinned regression digests per code.
- **Negative tests**, for every code: one half valid with the other garbage; halves swapped
  between two messages; a wrong context; a wrong message; a wrong code; lengths ±1; a trailing
  byte; a context over 255 bytes; ML-DSA hint malleability (out-of-order and duplicate hint
  indices, a non-zero unused byte, bad cut points); the `‖z‖∞ < γ₁ − β` bound at exactly the
  boundary; malformed secret keys and seeds.
- **Fault check:** a signature corrupted before release (a simulated fault) is caught in both
  signing modes.
- **Property tests:** random messages and contexts round-trip and reject any one-bit change;
  verification never panics on arbitrary input, including a valid ML-DSA half followed by
  arbitrary SLH-DSA bytes.

`cargo test -p rpl-sig` runs them all (the workspace builds the signature crates optimised in the
test profile, since SLH-DSA signing is slow unoptimised).

## Benchmarks

`examples/bench.rs` times, for a 1 KiB message, the median (with the minimum and maximum) of 25
runs after warm-up, in milliseconds:

- `generate`: both key generations from fresh seeds;
- `from_bytes`: loading a secret key (rederiving both halves and checking `PK.root`);
- `sign`: hedged signing, including the verify-after-sign check;
- `verify`: over 25 distinct messages and signatures.

Measured on an Apple M5 Ultra (aarch64), Rust 1.100.0, `--release`, RustCrypto backend with the
SHA-2 / HMAC zeroization on.

**Native (aarch64-apple-darwin).** `sha2` uses the CPU's SHA-256 and SHA-512 instructions here
(code 2's SLH-DSA-192s uses SHA-512 too), which most of SLH-DSA's cost goes through.

| Code | Composite | generate | from_bytes | sign (hedged, checked) | verify |
|---|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 10.27 (10.21-10.81) | 10.28 (10.21-10.40) | 77.52 (76.98-79.02) | 0.18 (0.18-0.20) |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 15.41 (15.14-16.04) | 15.40 (15.28-15.45) | 151.42 (150.89-153.01) | 0.24 (0.24-0.25) |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 0.30 (0.30-0.31) | 0.30 (0.30-0.32) | 4.23 (4.07-4.91) | 0.34 (0.33-0.36) |

**wasm32-wasip1 on V8** (Node 26.14 WASI, `examples/bench-node.mjs`; V8 is the engine Cloudflare
Workers run). Portable SHA-2, no `simd128`.

| Code | Composite | generate | from_bytes | sign (hedged, checked) | verify |
|---|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 41.78 (41.69-41.92) | 41.76 (41.68-42.12) | 316.89 (315.78-318.73) | 0.57 (0.56-0.62) |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 58.40 (58.24-58.78) | 60.15 (59.45-61.58) | 557.37 (547.07-564.41) | 0.73 (0.71-0.79) |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 1.03 (1.02-1.06) | 1.03 (1.01-1.05) | 17.07 (16.74-18.94) | 1.20 (1.13-1.24) |

**wasm32-wasip1 on wasmtime 48.0.11** (Cranelift).

| Code | Composite | generate | from_bytes | sign (hedged, checked) | verify |
|---|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 44.14 (44.02-45.52) | 44.08 (43.93-44.77) | 341.92 (340.52-344.28) | 0.64 (0.62-0.67) |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 62.12 (61.85-63.62) | 62.01 (61.83-63.66) | 577.23 (574.42-583.45) | 0.78 (0.76-0.83) |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 1.11 (1.10-1.18) | 1.11 (1.10-1.12) | 18.20 (17.83-20.16) | 1.27 (1.22-1.32) |

The verify-after-sign check adds one `verify` to each signature (about 0.2 % for code 1). The
SHA-2 / HMAC zeroization costs about 17 % of native signing (code 1 signs in about 65 ms natively
without it) and 2 to 3 % in wasm.

These are timings on a desktop CPU, not measurements inside a Cloudflare Worker. A Worker's
server CPU is typically slower per core than this one, and its CPU-time accounting differs, so
expect Worker signing times above the V8 figures. To reproduce:

```sh
cargo run --release -p rpl-sig --example bench -- 25
cargo build --release -p rpl-sig --example bench --target wasm32-wasip1
node crates/rpl-sig/examples/bench-node.mjs target/wasm32-wasip1/release/examples/bench.wasm 25
wasmtime run target/wasm32-wasip1/release/examples/bench.wasm 25
```

## License

Apache-2.0.

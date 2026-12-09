# rpl-sig

A strict composite post-quantum signature: **ML-DSA-87** (FIPS 204) together with **SLH-DSA**
(FIPS 205). A composite signature is valid only if **both** halves verify, under the same message
and context string. The crate provides this one primitive and nothing else; callers define the
message `M` and the context string `ctx`.

It is part of the trusted base of the Research Provenance Ledger's transparency log and of a
consensus engine that depends on this crate, so it is kept minimal: `no_std` + `alloc`,
`unsafe_code = forbid`, no randomness of its own, and it builds for `wasm32-unknown-unknown`.

## Construction

| Code | Composite | Public key | Signature | Secret key |
|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 2592 + 32 = 2624 B | 4627 + 7856 = 12483 B | 32 + 64 = 96 B |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 2592 + 48 = 2640 B | 4627 + 16224 = 20851 B | 32 + 96 = 128 B |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 2592 + 32 = 2624 B | 4627 + 17088 = 21715 B | 32 + 64 = 96 B |

- **Public key:** `pk_mldsa87 ‖ pk_slh`: FIPS 204 `pkEncode`, then `PK.seed ‖ PK.root`.
- **Signature:** `ML-DSA-87.Sign(sk1, M, ctx) ‖ SLH-DSA.Sign(sk2, M, ctx)`: *pure* FIPS 204
  §5.2 and FIPS 205 §10.2 signing of the caller's message bytes with the caller's context
  string. There is **no pre-hash**: both schemes hash `M` internally with randomisation, and a
  pre-hash would cap the composite at the pre-hash's collision resistance.
- **Secret key:** `ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`: the 32-byte ML-DSA key-generation
  seed `ξ` (FIPS 204 Algorithm 6; the expanded key is rederived from it), then the FIPS 205 §9.1
  SLH-DSA secret key. Decoding rederives both halves and rejects a `PK.root` that doesn't match.
- **Context string:** at most 255 bytes; longer is an error, when signing and when verifying.
- **Verification:** exact public-key and signature lengths for the code; strict decoding (the
  ML-DSA signature must pass every `sigDecode` / `HintBitUnpack` check and re-encode to the same
  bytes; every SLH-DSA byte string of the right length is a valid encoding); then both halves
  must verify under the same `M` and `ctx`. It never panics on untrusted input.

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

impl SigningKey { // zeroizes on drop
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

pub enum Error {
    UnknownAlgorithm, ContextTooLong, PublicKeyLength, SignatureLength, SecretKeyLength,
    SeedLength, InconsistentSecretKey, SigningFailed, InvalidSignature,
}
```

`sign` is the hedged variant of both schemes: ML-DSA's 32-byte `rnd`, then SLH-DSA's `n`-byte
`addrnd`, are drawn from the caller's `rand_core::CryptoRng` (re-exported as
`rpl_sig::rand_core`). `sign_deterministic` uses the deterministic variants (FIPS 204's
`rnd = {0}^32`, FIPS 205's `opt_rand = PK.seed`).

## Backends

The two primitives sit behind internal traits (`MlDsa87`, `SlhDsa<P>`), so another backend can
be added as a feature with no change to the public API. The default, and currently only, backend
is the `rustcrypto` feature:

- [`ml-dsa`](https://crates.io/crates/ml-dsa) 0.1.3 (at least 0.1.2 is required: earlier
  versions are affected by CVE-2026-24850), features `alloc`, `rand_core`, `zeroize`;
- [`slh-dsa`](https://crates.io/crates/slh-dsa) 0.2.0, feature `zeroize`.

## Tests

- **Known-answer tests** ([`kat/`](kat/)): test cases vendored verbatim from the
  [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
  `internalProjection.json` files: ML-DSA-87 keyGen, sigGen (external interface, pure;
  deterministic and hedged) and sigVer; SLH-DSA-SHA2-128s, -192s and -128f keyGen, sigGen and
  sigVer. [`kat/extract.py`](kat/extract.py) regenerates them. They run against the backend
  traits, so every backend is held to them.
- **Construction:** a composite signature is byte-for-byte the concatenation of the two pure FIPS
  signatures computed directly with the RustCrypto crates; pinned regression digests per code.
- **Negative tests**, for every code: one half valid with the other garbage; halves swapped
  between two messages; a wrong context; a wrong message; a wrong code; lengths ±1; a trailing
  byte; a context over 255 bytes; ML-DSA hint malleability (out-of-order and duplicate hint
  indices, a non-zero unused byte, bad cut points); malformed secret keys and seeds.
- **Property tests:** random messages and contexts round-trip and reject any one-bit change;
  verification never panics on arbitrary input.

`cargo test -p rpl-sig` runs them all (the workspace builds the signature crates optimised in the
test profile, since SLH-DSA signing is slow unoptimised).

## Benchmarks

`examples/bench.rs` times key generation (`generate`), hedged signing and verification of a
1 KiB message: the median, with the minimum and maximum, of 25 runs, in milliseconds. Measured on
an Apple M5 Ultra (aarch64), Rust 1.100.0, `--release`, RustCrypto backend.

**Native (aarch64-apple-darwin).** `sha2` uses the CPU's SHA-256 instructions here, which most of
SLH-DSA's cost goes through.

| Code | Composite | keygen | sign (hedged) | verify |
|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 8.49 (8.43-14.37) | 63.42 (63.18-64.29) | 0.16 (0.16-0.18) |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 12.92 (12.77-13.08) | 127.82 (127.25-129.02) | 0.21 (0.21-0.28) |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 0.27 (0.27-0.35) | 3.24 (3.13-3.68) | 0.29 (0.28-0.30) |

**wasm32-wasip1 on V8** (Node 26.14 WASI, `examples/bench-node.mjs`; V8 is the engine Cloudflare
Workers run). Portable SHA-256, no `simd128`.

| Code | Composite | keygen | sign (hedged) | verify |
|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 40.84 (40.75-45.09) | 309.26 (308.45-312.56) | 0.59 (0.56-1.31) |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 57.34 (57.21-58.96) | 536.09 (534.94-538.04) | 0.71 (0.70-1.25) |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 1.00 (0.99-1.07) | 15.27 (14.92-16.52) | 1.15 (1.13-1.37) |

**wasm32-wasip1 on wasmtime 48.0.11** (Cranelift).

| Code | Composite | keygen | sign (hedged) | verify |
|---|---|---|---|---|
| 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 41.31 (41.23-42.41) | 319.69 (318.84-321.08) | 0.60 (0.59-0.67) |
| 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 59.26 (59.18-59.68) | 554.41 (552.78-558.52) | 0.75 (0.74-0.78) |
| 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 1.06 (1.05-1.10) | 15.97 (15.58-17.30) | 1.19 (1.18-1.29) |

These are wasm timings on a desktop CPU, not measurements inside a Cloudflare Worker; a Worker's
CPU and its CPU-time accounting will differ. To reproduce:

```sh
cargo run --release -p rpl-sig --example bench -- 25
cargo build --release -p rpl-sig --example bench --target wasm32-wasip1
node crates/rpl-sig/examples/bench-node.mjs target/wasm32-wasip1/release/examples/bench.wasm 25
wasmtime run target/wasm32-wasip1/release/examples/bench.wasm 25
```

## License

Apache-2.0.

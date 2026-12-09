//! # rpl-sig
//!
//! A strict composite post-quantum signature: ML-DSA-87 (FIPS 204) together with SLH-DSA
//! (FIPS 205). A composite signature is valid only if **both** halves verify, under the same
//! message and context string.
//!
//! The crate provides this one primitive and nothing else: callers define the message `M` and the
//! context string `ctx`; no framing is added here.
//!
//! ## Construction
//!
//! | Code | [`Algorithm`] | Public key | Signature | Secret key |
//! |---|---|---|---|---|
//! | 1 | ML-DSA-87 + SLH-DSA-SHA2-128s | 2592 + 32 = 2624 B | 4627 + 7856 = 12483 B | 32 + 64 = 96 B |
//! | 2 | ML-DSA-87 + SLH-DSA-SHA2-192s | 2592 + 48 = 2640 B | 4627 + 16224 = 20851 B | 32 + 96 = 128 B |
//! | 3 | ML-DSA-87 + SLH-DSA-SHA2-128f | 2592 + 32 = 2624 B | 4627 + 17088 = 21715 B | 32 + 64 = 96 B |
//!
//! - **Public key:** `pk_mldsa87 ‖ pk_slh`, where `pk_mldsa87` is FIPS 204 `pkEncode` and `pk_slh`
//!   is `PK.seed ‖ PK.root` (FIPS 205 §9.1).
//! - **Signature:** `ML-DSA-87.Sign(sk1, M, ctx) ‖ SLH-DSA.Sign(sk2, M, ctx)`: the *pure* signing
//!   of FIPS 204 §5.2 (Algorithm 2) and FIPS 205 §10.2 (Algorithm 22) over the caller's message
//!   bytes, with the caller's context string. There is **no pre-hash**: both schemes hash `M`
//!   internally, with randomisation.
//! - **Secret key:** `ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`. The ML-DSA half is the 32-byte
//!   key-generation seed `ξ` of FIPS 204 Algorithm 6 (from which the expanded key is rederived);
//!   the SLH-DSA half is the FIPS 205 §9.1 secret key. [`SigningKey::from_bytes`] rederives both
//!   halves from the seeds and rejects an SLH-DSA half whose `PK.root` doesn't match.
//! - **Context string:** at most [`MAX_CONTEXT_LEN`] (255) bytes; a longer one is
//!   [`Error::ContextTooLong`] when signing and when verifying.
//!
//! ## Verification
//!
//! [`verify`] checks the exact public-key and signature lengths for the code, splits both at the
//! fixed ML-DSA-87 lengths, decodes each half strictly (the ML-DSA signature must pass every
//! `sigDecode` / `HintBitUnpack` check and re-encode to the same bytes), and requires both halves
//! to verify under the same `M` and `ctx`. It never panics on untrusted input.
//!
//! ## Randomness
//!
//! The crate is `no_std` (with `alloc`) and draws no randomness of its own: hedged signing and
//! [`SigningKey::generate`] take the caller's [`rand_core::CryptoRng`]. Key generation from
//! caller-supplied seeds ([`SigningKey::from_seeds`]) and deterministic signing
//! ([`SigningKey::sign_deterministic`]) need none.
//!
//! ## Example
//!
//! ```
//! use rpl_sig::{Algorithm, SigningKey, verify};
//!
//! # fn main() -> Result<(), rpl_sig::Error> {
//! let mut rng = rand::rng(); // any `rand_core::CryptoRng`
//! let alg = Algorithm::try_from(3)?;
//! let key = SigningKey::generate(alg, &mut rng);
//! let sig = key.sign(b"message", b"context", &mut rng)?;
//! verify(alg, key.public_key().as_bytes(), b"message", b"context", &sig)?;
//! assert!(verify(alg, key.public_key().as_bytes(), b"message", b"other", &sig).is_err());
//! # Ok(()) }
//! ```
//!
//! ## Backends
//!
//! The two primitives sit behind small internal traits. The default (and currently only) backend
//! is `RustCrypto`'s `ml-dsa` and `slh-dsa` crates (the `rustcrypto` feature); another backend
//! can be added as a feature without any change to this API.

#![no_std]

extern crate alloc;

mod backend;
#[cfg(test)]
mod kat_tests;

use alloc::vec::Vec;
use core::fmt;

pub use rand_core;
use rand_core::CryptoRng;
use zeroize::ZeroizeOnDrop;
pub use zeroize::Zeroizing;

use backend::{
    ML_PK_LEN, ML_SEED_LEN, ML_SIG_LEN, Ml, MlDsa87, Sha2_128f, Sha2_128s, Sha2_192s, Slh, SlhDsa,
    SlhParams,
};

/// The longest context string FIPS 204 and FIPS 205 allow, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// The length of the ML-DSA-87 public key, the first part of every composite public key.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = ML_PK_LEN;

/// The length of the ML-DSA-87 signature, the first part of every composite signature.
pub const ML_DSA_87_SIGNATURE_LEN: usize = ML_SIG_LEN;

/// The length of the ML-DSA key-generation seed `ξ`, the first part of every composite secret key.
pub const ML_DSA_SEED_LEN: usize = ML_SEED_LEN;

/// A composite algorithm: ML-DSA-87 with one SLH-DSA parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Code 1: ML-DSA-87 + SLH-DSA-SHA2-128s.
    MlDsa87SlhDsaSha2_128s,
    /// Code 2: ML-DSA-87 + SLH-DSA-SHA2-192s.
    MlDsa87SlhDsaSha2_192s,
    /// Code 3: ML-DSA-87 + SLH-DSA-SHA2-128f.
    MlDsa87SlhDsaSha2_128f,
}

impl Algorithm {
    /// Every algorithm, in code order.
    pub const ALL: [Self; 3] = [
        Self::MlDsa87SlhDsaSha2_128s,
        Self::MlDsa87SlhDsaSha2_192s,
        Self::MlDsa87SlhDsaSha2_128f,
    ];

    /// The algorithm's `u16` code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::MlDsa87SlhDsaSha2_128s => 1,
            Self::MlDsa87SlhDsaSha2_192s => 2,
            Self::MlDsa87SlhDsaSha2_128f => 3,
        }
    }

    /// The SLH-DSA security parameter `n`: the length of each SLH-DSA seed.
    #[must_use]
    pub const fn slh_dsa_n(self) -> usize {
        match self {
            Self::MlDsa87SlhDsaSha2_128s => Sha2_128s::N,
            Self::MlDsa87SlhDsaSha2_192s => Sha2_192s::N,
            Self::MlDsa87SlhDsaSha2_128f => Sha2_128f::N,
        }
    }

    const fn slh_signature_len(self) -> usize {
        match self {
            Self::MlDsa87SlhDsaSha2_128s => Sha2_128s::SIG_LEN,
            Self::MlDsa87SlhDsaSha2_192s => Sha2_192s::SIG_LEN,
            Self::MlDsa87SlhDsaSha2_128f => Sha2_128f::SIG_LEN,
        }
    }

    /// The composite public-key length: `2592 + 2n`.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        ML_PK_LEN + 2 * self.slh_dsa_n()
    }

    /// The composite signature length: `4627 +` the SLH-DSA signature length.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        ML_SIG_LEN + self.slh_signature_len()
    }

    /// The composite secret-key length: `32 + 4n`.
    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        ML_SEED_LEN + 4 * self.slh_dsa_n()
    }
}

impl TryFrom<u16> for Algorithm {
    type Error = Error;

    fn try_from(code: u16) -> Result<Self, Error> {
        match code {
            1 => Ok(Self::MlDsa87SlhDsaSha2_128s),
            2 => Ok(Self::MlDsa87SlhDsaSha2_192s),
            3 => Ok(Self::MlDsa87SlhDsaSha2_128f),
            _ => Err(Error::UnknownAlgorithm),
        }
    }
}

impl From<Algorithm> for u16 {
    fn from(alg: Algorithm) -> u16 {
        alg.code()
    }
}

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// The algorithm code isn't 1, 2 or 3.
    UnknownAlgorithm,
    /// The context string is longer than [`MAX_CONTEXT_LEN`] bytes.
    ContextTooLong,
    /// The public key doesn't have the exact length for the algorithm.
    PublicKeyLength,
    /// The signature doesn't have the exact length for the algorithm.
    SignatureLength,
    /// The secret key doesn't have the exact length for the algorithm.
    SecretKeyLength,
    /// A seed doesn't have the exact length for the algorithm.
    SeedLength,
    /// The SLH-DSA half of the secret key doesn't match the key its seeds derive.
    InconsistentSecretKey,
    /// A backend failed to produce a signature.
    SigningFailed,
    /// The signature is invalid: a half failed to decode strictly or failed to verify.
    InvalidSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownAlgorithm => "unknown composite algorithm code",
            Self::ContextTooLong => "context string longer than 255 bytes",
            Self::PublicKeyLength => "wrong public-key length for the algorithm",
            Self::SignatureLength => "wrong signature length for the algorithm",
            Self::SecretKeyLength => "wrong secret-key length for the algorithm",
            Self::SeedLength => "wrong seed length for the algorithm",
            Self::InconsistentSecretKey => "SLH-DSA secret key inconsistent with its seeds",
            Self::SigningFailed => "signing failed",
            Self::InvalidSignature => "invalid signature",
        })
    }
}

impl core::error::Error for Error {}

/// Verifies a composite signature: `Ok(())` only if the lengths are exact for `alg`, both halves
/// decode strictly, and both halves verify over `msg` with `ctx`.
///
/// # Errors
///
/// [`Error::ContextTooLong`], [`Error::PublicKeyLength`], [`Error::SignatureLength`] or
/// [`Error::InvalidSignature`].
pub fn verify(
    alg: Algorithm,
    public_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    if public_key.len() != alg.public_key_len() {
        return Err(Error::PublicKeyLength);
    }
    if signature.len() != alg.signature_len() {
        return Err(Error::SignatureLength);
    }
    let (ml_pk, slh_pk) = public_key.split_at(ML_PK_LEN);
    let (ml_sig, slh_sig) = signature.split_at(ML_SIG_LEN);
    let (Ok(ml_pk), Ok(ml_sig)) = (<&[u8; ML_PK_LEN]>::try_from(ml_pk), ml_sig.try_into()) else {
        return Err(Error::InvalidSignature);
    };
    if !Ml::verify(ml_pk, msg, ctx, ml_sig) {
        return Err(Error::InvalidSignature);
    }
    let slh_valid = match alg {
        Algorithm::MlDsa87SlhDsaSha2_128s => {
            <Slh as SlhDsa<Sha2_128s>>::verify(slh_pk, msg, ctx, slh_sig)
        }
        Algorithm::MlDsa87SlhDsaSha2_192s => {
            <Slh as SlhDsa<Sha2_192s>>::verify(slh_pk, msg, ctx, slh_sig)
        }
        Algorithm::MlDsa87SlhDsaSha2_128f => {
            <Slh as SlhDsa<Sha2_128f>>::verify(slh_pk, msg, ctx, slh_sig)
        }
    };
    if slh_valid {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

/// A composite public key, length-checked for its algorithm.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    alg: Algorithm,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// A public key from its encoding `pk_mldsa87 ‖ pk_slh`.
    ///
    /// # Errors
    ///
    /// [`Error::PublicKeyLength`] if `bytes` isn't exactly [`Algorithm::public_key_len`] long.
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != alg.public_key_len() {
            return Err(Error::PublicKeyLength);
        }
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    /// The key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The encoding `pk_mldsa87 ‖ pk_slh`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies a composite signature under this key; see [`verify`].
    ///
    /// # Errors
    ///
    /// As [`verify`].
    pub fn verify(&self, msg: &[u8], ctx: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify(self.alg, &self.bytes, msg, ctx, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

enum SlhKey {
    Sha2_128s(<Slh as SlhDsa<Sha2_128s>>::SigningKey),
    Sha2_192s(<Slh as SlhDsa<Sha2_192s>>::SigningKey),
    Sha2_128f(<Slh as SlhDsa<Sha2_128f>>::SigningKey),
}

/// Runs `$body` with `$k` bound to the SLH-DSA key and `P` to its parameter set.
macro_rules! with_slh {
    ($key:expr, $k:ident => $body:expr) => {
        match $key {
            SlhKey::Sha2_128s($k) => {
                type P = Sha2_128s;
                $body
            }
            SlhKey::Sha2_192s($k) => {
                type P = Sha2_192s;
                $body
            }
            SlhKey::Sha2_128f($k) => {
                type P = Sha2_128f;
                $body
            }
        }
    };
}

/// A composite signing key. Its secret material is zeroized on drop.
pub struct SigningKey {
    alg: Algorithm,
    xi: Zeroizing<[u8; ML_SEED_LEN]>,
    ml: <Ml as MlDsa87>::SigningKey,
    slh: SlhKey,
    public: PublicKey,
}

impl SigningKey {
    /// Deterministic key generation from caller-supplied seeds: `xi` is the ML-DSA seed `ξ`
    /// (FIPS 204 Algorithm 6); `slh_sk_seed`, `slh_sk_prf` and `slh_pk_seed` are SLH-DSA's
    /// `SK.seed`, `SK.prf` and `PK.seed` (FIPS 205 Algorithm 18), each
    /// [`Algorithm::slh_dsa_n`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::SeedLength`] if an SLH-DSA seed has the wrong length.
    #[allow(
        clippy::similar_names,
        reason = "the FIPS 205 names SK.seed and PK.seed"
    )]
    pub fn from_seeds(
        alg: Algorithm,
        xi: &[u8; ML_DSA_SEED_LEN],
        slh_sk_seed: &[u8],
        slh_sk_prf: &[u8],
        slh_pk_seed: &[u8],
    ) -> Result<Self, Error> {
        let (sk, prf, pk) = (slh_sk_seed, slh_sk_prf, slh_pk_seed);
        let slh = match alg {
            Algorithm::MlDsa87SlhDsaSha2_128s => {
                <Slh as SlhDsa<Sha2_128s>>::keygen(sk, prf, pk).map(SlhKey::Sha2_128s)
            }
            Algorithm::MlDsa87SlhDsaSha2_192s => {
                <Slh as SlhDsa<Sha2_192s>>::keygen(sk, prf, pk).map(SlhKey::Sha2_192s)
            }
            Algorithm::MlDsa87SlhDsaSha2_128f => {
                <Slh as SlhDsa<Sha2_128f>>::keygen(sk, prf, pk).map(SlhKey::Sha2_128f)
            }
        }
        .ok_or(Error::SeedLength)?;
        let (ml, ml_pk) = Ml::keygen(xi);
        let mut bytes = Vec::with_capacity(alg.public_key_len());
        bytes.extend_from_slice(&ml_pk);
        bytes.extend_from_slice(&with_slh!(&slh, k => <Slh as SlhDsa<P>>::public_key(k)));
        Ok(Self {
            alg,
            xi: Zeroizing::new(*xi),
            ml,
            slh,
            public: PublicKey { alg, bytes },
        })
    }

    /// Key generation with seeds drawn from `rng`: `ξ` (32 bytes), then `SK.seed`, `SK.prf` and
    /// `PK.seed` (`n` bytes each).
    pub fn generate<R: CryptoRng + ?Sized>(alg: Algorithm, rng: &mut R) -> Self {
        let n = alg.slh_dsa_n();
        let mut xi = Zeroizing::new([0u8; ML_SEED_LEN]);
        let mut seeds = Zeroizing::new(alloc::vec![0u8; 3 * n]);
        rng.fill_bytes(xi.as_mut());
        rng.fill_bytes(&mut seeds);
        let (sk_seed, rest) = seeds.split_at(n);
        let (sk_prf, pk_seed) = rest.split_at(n);
        match Self::from_seeds(alg, &xi, sk_seed, sk_prf, pk_seed) {
            Ok(key) => key,
            // The seeds were cut to `alg.slh_dsa_n()` bytes just above.
            Err(_) => unreachable!("seed lengths match the algorithm"),
        }
    }

    /// A signing key from its encoding `ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`. Both halves
    /// are rederived from the seeds; the encoded `PK.root` must match the derived one.
    ///
    /// # Errors
    ///
    /// [`Error::SecretKeyLength`] or [`Error::InconsistentSecretKey`].
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != alg.secret_key_len() {
            return Err(Error::SecretKeyLength);
        }
        let n = alg.slh_dsa_n();
        let (xi, slh) = bytes.split_at(ML_SEED_LEN);
        let xi: &[u8; ML_SEED_LEN] = xi.try_into().map_err(|_| Error::SecretKeyLength)?;
        let key = Self::from_seeds(alg, xi, &slh[..n], &slh[n..2 * n], &slh[2 * n..3 * n])?;
        // Only `PK.root` can differ: the other three fields were the key's inputs.
        if key.public.bytes[ML_PK_LEN..] != slh[2 * n..] {
            return Err(Error::InconsistentSecretKey);
        }
        Ok(key)
    }

    /// The encoding `ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` ([`Algorithm::secret_key_len`]
    /// bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.alg.secret_key_len()));
        out.extend_from_slice(self.xi.as_ref());
        out.extend_from_slice(&with_slh!(&self.slh, k => <Slh as SlhDsa<P>>::secret_key(k)));
        out
    }

    /// The key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The composite public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Hedged signing: `ML-DSA-87.Sign(sk1, M, ctx) ‖ SLH-DSA.Sign(sk2, M, ctx)`, with ML-DSA's
    /// 32-byte `rnd` and then SLH-DSA's `n`-byte `addrnd` drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`], or [`Error::SigningFailed`] if a backend fails.
    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(Error::ContextTooLong);
        }
        let mut out = alloc::vec![0u8; self.alg.signature_len()];
        let (ml_out, slh_out) = out.split_at_mut(ML_SIG_LEN);
        let ml_out: &mut [u8; ML_SIG_LEN] = ml_out.try_into().map_err(|_| Error::SigningFailed)?;
        Ml::sign_hedged(&self.ml, msg, ctx, rng, ml_out)?;
        with_slh!(&self.slh, k => <Slh as SlhDsa<P>>::sign_hedged(k, msg, ctx, rng, slh_out))?;
        Ok(out)
    }

    /// Deterministic signing: the same construction with the deterministic variants of both
    /// schemes (FIPS 204's `rnd = {0}^32`; FIPS 205's `opt_rand = PK.seed`). The same key,
    /// message and context always give the same signature.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`], or [`Error::SigningFailed`] if a backend fails.
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(Error::ContextTooLong);
        }
        let mut out = alloc::vec![0u8; self.alg.signature_len()];
        let (ml_out, slh_out) = out.split_at_mut(ML_SIG_LEN);
        let ml_out: &mut [u8; ML_SIG_LEN] = ml_out.try_into().map_err(|_| Error::SigningFailed)?;
        Ml::sign_deterministic(&self.ml, msg, ctx, ml_out)?;
        with_slh!(&self.slh, k => <Slh as SlhDsa<P>>::sign_deterministic(k, msg, ctx, slh_out))?;
        Ok(out)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

// `xi` is `Zeroizing`, and both backend keys zeroize their secret material on drop.
impl ZeroizeOnDrop for SigningKey {}

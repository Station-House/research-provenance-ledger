//! The two primitives behind small internal traits, so that a backend can be swapped without any
//! change to the public API.
//!
//! A backend implements [`MlDsa87`] once, or [`SlhDsa`] for each of the three parameter sets, or
//! both. Every byte string handed to a backend has already been length-checked by the caller (the
//! crate's public functions); a backend still never panics on a wrong length, it returns `false` or
//! an error instead.
//!
//! Backends are chosen per primitive, by additive features. If several backends for one primitive
//! are enabled (for example through Cargo's feature unification), the first in the precedence order
//! below wins, so every feature combination compiles. Today there is one backend per primitive:
//!
//! - ML-DSA-87: `rustcrypto-ml-dsa`;
//! - SLH-DSA: `rustcrypto-slh-dsa`.
//!
//! A new backend goes ahead of or behind these in the `cfg`s below, by decision.

use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::Error;

#[cfg(feature = "rustcrypto-ml-dsa")]
pub(crate) mod rustcrypto_ml_dsa;
#[cfg(feature = "rustcrypto-slh-dsa")]
pub(crate) mod rustcrypto_slh_dsa;

#[cfg(feature = "rustcrypto-ml-dsa")]
pub(crate) use rustcrypto_ml_dsa::RustCryptoMlDsa87 as Ml;
#[cfg(not(feature = "rustcrypto-ml-dsa"))]
compile_error!("rpl-sig needs an ML-DSA-87 backend: enable `rustcrypto-ml-dsa`");

#[cfg(feature = "rustcrypto-slh-dsa")]
pub(crate) use rustcrypto_slh_dsa::RustCryptoSlhDsa as Slh;
#[cfg(not(feature = "rustcrypto-slh-dsa"))]
compile_error!("rpl-sig needs an SLH-DSA backend: enable `rustcrypto-slh-dsa`");

/// ML-DSA-87 public key length (FIPS 204, Table 2).
pub(crate) const ML_PK_LEN: usize = 2592;
/// ML-DSA-87 signature length (FIPS 204, Table 2).
pub(crate) const ML_SIG_LEN: usize = 4627;
/// ML-DSA key-generation seed ξ length (FIPS 204, Algorithm 1).
pub(crate) const ML_SEED_LEN: usize = 32;

/// ML-DSA-87 (FIPS 204), pure signing only.
pub(crate) trait MlDsa87 {
    /// A signing key. It must zeroize its secret material on drop, and should be small to move
    /// (box large expanded keys).
    type SigningKey: ZeroizeOnDrop;

    /// `ML-DSA.KeyGen_internal(ξ)` (FIPS 204, Algorithm 6): the signing key and the encoded
    /// public key.
    fn keygen(xi: &[u8; ML_SEED_LEN]) -> (Self::SigningKey, [u8; ML_PK_LEN]);

    /// Hedged `ML-DSA.Sign(sk, M, ctx)` (FIPS 204, Algorithm 2), with the 32-byte `rnd` drawn
    /// from `rng`. `ctx` is at most 255 bytes (checked by the caller).
    fn sign_hedged<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error>;

    /// Deterministic `ML-DSA.Sign(sk, M, ctx)` (FIPS 204, Algorithm 2 with `rnd = {0}^32`).
    fn sign_deterministic(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error>;

    /// `ML-DSA.Verify(pk, M, σ, ctx)` (FIPS 204, Algorithm 3), with strict decoding: `σ` must
    /// decode under `sigDecode` (including every `HintBitUnpack` check) and re-encode to the same
    /// bytes.
    fn verify(pk: &[u8; ML_PK_LEN], msg: &[u8], ctx: &[u8], sig: &[u8; ML_SIG_LEN]) -> bool;

    /// Signs with a key given in FIPS 204 `skEncode` form, for the ACVP known-answer tests (which
    /// give expanded keys, not seeds): hedged with `rng`, or deterministic if it is `None`.
    #[cfg(test)]
    fn kat_sign_expanded<R: CryptoRng + ?Sized>(
        expanded_sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rng: Option<&mut R>,
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error>;
}

/// An SLH-DSA parameter set (FIPS 205, Table 2).
pub(crate) trait SlhParams {
    /// The security parameter `n`: the length of each seed, of `PK.seed` and of `PK.root`.
    const N: usize;
    /// The signature length.
    const SIG_LEN: usize;
}

/// SLH-DSA-SHA2-128s.
pub(crate) enum Sha2_128s {}
/// SLH-DSA-SHA2-192s.
pub(crate) enum Sha2_192s {}
/// SLH-DSA-SHA2-128f.
pub(crate) enum Sha2_128f {}

impl SlhParams for Sha2_128s {
    const N: usize = 16;
    const SIG_LEN: usize = 7856;
}
impl SlhParams for Sha2_192s {
    const N: usize = 24;
    const SIG_LEN: usize = 16224;
}
impl SlhParams for Sha2_128f {
    const N: usize = 16;
    const SIG_LEN: usize = 17088;
}

/// SLH-DSA (FIPS 205) for the parameter set `P`, pure signing only.
pub(crate) trait SlhDsa<P: SlhParams> {
    /// A signing key. It must zeroize its secret material on drop.
    type SigningKey: ZeroizeOnDrop;

    /// `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205, Algorithm 18). Each seed is
    /// `P::N` bytes; `None` otherwise.
    fn keygen(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Option<Self::SigningKey>;

    /// The public key `PK.seed ‖ PK.root` (`2 * P::N` bytes).
    fn public_key(sk: &Self::SigningKey) -> alloc::vec::Vec<u8>;

    /// The secret key `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` (`4 * P::N` bytes, FIPS 205 §9.1).
    fn secret_key(sk: &Self::SigningKey) -> Zeroizing<alloc::vec::Vec<u8>>;

    /// Hedged `slh_sign(M, ctx, SK)` (FIPS 205, Algorithm 22), with `addrnd` (`P::N` bytes) drawn
    /// from `rng`. `out` is `P::SIG_LEN` bytes and `ctx` at most 255 bytes.
    fn sign_hedged<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error>;

    /// Deterministic `slh_sign(M, ctx, SK)` (FIPS 205, Algorithm 22 with `opt_rand = PK.seed`).
    fn sign_deterministic(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error>;

    /// `slh_verify(M, SIG, ctx, PK)` (FIPS 205, Algorithm 24). `false` on any wrong length.
    fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
}

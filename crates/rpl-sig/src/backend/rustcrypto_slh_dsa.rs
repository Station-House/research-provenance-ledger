//! The `RustCrypto` SLH-DSA backend: the `slh-dsa` crate.

use alloc::vec::Vec;

use rand_core::CryptoRng;
use slh_dsa::{SignatureLen, SigningKeyLen, VerifyingKeyLen};
use typenum::Unsigned;
use zeroize::Zeroizing;

use super::{Sha2_128f, Sha2_128s, Sha2_192s, SlhDsa, SlhParams};
use crate::Error;

/// SLH-DSA from the `slh-dsa` crate.
pub(crate) enum RustCryptoSlhDsa {}

/// Our parameter-set markers, mapped to the crate's.
pub(crate) trait RustCryptoParams: SlhParams {
    type Set: slh_dsa::ParameterSet;

    /// Fails to compile if our lengths and the crate's ever disagree: `slh_keygen_internal`
    /// panics on a seed of the wrong length, so the length guard in `keygen` must match it.
    const LENGTHS_MATCH: () = assert!(
        2 * Self::N == <<Self::Set as VerifyingKeyLen>::VkLen as Unsigned>::USIZE
            && 4 * Self::N == <<Self::Set as SigningKeyLen>::SkLen as Unsigned>::USIZE
            && Self::SIG_LEN == <<Self::Set as SignatureLen>::SigLen as Unsigned>::USIZE
    );
}
impl RustCryptoParams for Sha2_128s {
    type Set = slh_dsa::Sha2_128s;
}
impl RustCryptoParams for Sha2_192s {
    type Set = slh_dsa::Sha2_192s;
}
impl RustCryptoParams for Sha2_128f {
    type Set = slh_dsa::Sha2_128f;
}

impl<P: RustCryptoParams> SlhDsa<P> for RustCryptoSlhDsa {
    // `slh_dsa::SigningKey` zeroizes on drop (the `zeroize` feature). It is 4n bytes plus a little.
    type SigningKey = slh_dsa::SigningKey<P::Set>;

    fn keygen(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Option<Self::SigningKey> {
        let () = P::LENGTHS_MATCH;
        if sk_seed.len() != P::N || sk_prf.len() != P::N || pk_seed.len() != P::N {
            return None;
        }
        // FIPS 205 Algorithm 18. The crate exposes it, `#[doc(hidden)]`, for known-answer testing;
        // it is the only seed-based key generation it offers (hence the exact version pin).
        Some(slh_dsa::SigningKey::<P::Set>::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        ))
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        sk.as_ref().to_bytes().to_vec()
    }

    fn secret_key(sk: &Self::SigningKey) -> Zeroizing<Vec<u8>> {
        let bytes = Zeroizing::new(sk.to_bytes());
        Zeroizing::new(bytes.to_vec())
    }

    fn sign_hedged<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
        out: &mut [u8],
    ) -> Result<(), Error> {
        let mut addrnd = Zeroizing::new(alloc::vec![0u8; P::N]);
        rng.fill_bytes(&mut addrnd);
        let sig = sk
            .try_sign_with_context(msg, ctx, Some(&addrnd))
            .map_err(|_| Error::SigningFailed)?;
        copy_exact(out, &sig.to_bytes())
    }

    fn sign_deterministic(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let sig = sk
            .try_sign_with_context(msg, ctx, None)
            .map_err(|_| Error::SigningFailed)?;
        copy_exact(out, &sig.to_bytes())
    }

    fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        // Both conversions check the exact length; every byte string of that length is a valid
        // SLH-DSA key or signature encoding.
        let Ok(vk) = slh_dsa::VerifyingKey::<P::Set>::try_from(pk) else {
            return false;
        };
        let Ok(sig) = slh_dsa::Signature::<P::Set>::try_from(sig) else {
            return false;
        };
        vk.try_verify_with_context(msg, ctx, &sig).is_ok()
    }
}

fn copy_exact(out: &mut [u8], src: &[u8]) -> Result<(), Error> {
    if out.len() != src.len() {
        return Err(Error::SigningFailed);
    }
    out.copy_from_slice(src);
    Ok(())
}

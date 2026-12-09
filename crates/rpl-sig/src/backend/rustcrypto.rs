//! The `RustCrypto` backend: `ml-dsa` and `slh-dsa`.

use alloc::vec::Vec;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Signature, VerifyingKey};
use rand_core::CryptoRng;
use zeroize::{Zeroize, Zeroizing};

use super::{
    ML_PK_LEN, ML_SEED_LEN, ML_SIG_LEN, MlDsa87, Sha2_128f, Sha2_128s, Sha2_192s, SlhDsa, SlhParams,
};
use crate::Error;

/// ML-DSA-87 from the `ml-dsa` crate.
pub(crate) enum RustCryptoMlDsa87 {}

type P87 = ml_dsa::MlDsa87;

impl MlDsa87 for RustCryptoMlDsa87 {
    // `ExpandedSigningKey` zeroizes on drop (the `zeroize` feature).
    type SigningKey = ExpandedSigningKey<P87>;

    fn keygen(xi: &[u8; ML_SEED_LEN]) -> (Self::SigningKey, [u8; ML_PK_LEN]) {
        let mut seed = ml_dsa::Seed::from(*xi);
        let sk = ExpandedSigningKey::<P87>::from_seed(&seed);
        seed.zeroize();
        let pk: [u8; ML_PK_LEN] = sk.verifying_key().encode().into();
        (sk, pk)
    }

    fn sign_hedged<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error> {
        let sig = sk
            .sign_randomized(msg, ctx, rng)
            .map_err(|_| Error::SigningFailed)?;
        out.copy_from_slice(&sig.encode());
        Ok(())
    }

    fn sign_deterministic(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error> {
        let sig = sk
            .sign_deterministic(msg, ctx)
            .map_err(|_| Error::SigningFailed)?;
        out.copy_from_slice(&sig.encode());
        Ok(())
    }

    fn verify(pk: &[u8; ML_PK_LEN], msg: &[u8], ctx: &[u8], sig: &[u8; ML_SIG_LEN]) -> bool {
        // pkDecode accepts every byte string of the right length; re-encoding guards that.
        let pk_enc = EncodedVerifyingKey::<P87>::from(*pk);
        let vk = VerifyingKey::<P87>::decode(&pk_enc);
        if vk.encode() != pk_enc {
            return false;
        }
        // sigDecode runs HintBitUnpack's checks and the ‖z‖∞ bound; requiring the decoded
        // signature to re-encode to the same bytes rules out any other non-canonical encoding.
        let sig_enc = EncodedSignature::<P87>::from(*sig);
        let Some(sigma) = Signature::<P87>::decode(&sig_enc) else {
            return false;
        };
        if sigma.encode() != sig_enc {
            return false;
        }
        vk.verify_with_context(msg, ctx, &sigma)
    }

    #[cfg(test)]
    fn kat_signing_key_from_expanded(sk: &[u8]) -> Option<Self::SigningKey> {
        let enc = ml_dsa::ExpandedSigningKeyBytes::<P87>::try_from(sk).ok()?;
        #[allow(deprecated)] // `skDecode`: only the ACVP vectors use expanded keys
        Some(ExpandedSigningKey::<P87>::from_expanded(&enc))
    }
}

/// SLH-DSA from the `slh-dsa` crate.
pub(crate) enum RustCryptoSlhDsa {}

/// Our parameter-set markers, mapped to the crate's.
pub(crate) trait RustCryptoParams: SlhParams {
    type Set: slh_dsa::ParameterSet;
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
    // `slh_dsa::SigningKey` zeroizes on drop (the `zeroize` feature).
    type SigningKey = slh_dsa::SigningKey<P::Set>;

    fn keygen(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Option<Self::SigningKey> {
        if sk_seed.len() != P::N || sk_prf.len() != P::N || pk_seed.len() != P::N {
            return None;
        }
        // FIPS 205 Algorithm 18. The crate exposes it for known-answer testing; it is the only
        // seed-based key generation it offers.
        Some(slh_dsa::SigningKey::<P::Set>::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        ))
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        sk.as_ref().to_bytes().to_vec()
    }

    fn secret_key(sk: &Self::SigningKey) -> Zeroizing<Vec<u8>> {
        let mut bytes = sk.to_bytes();
        let out = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        out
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

//! The `RustCrypto` ML-DSA-87 backend: the `ml-dsa` crate.

use alloc::boxed::Box;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Signature, VerifyingKey};
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{ML_PK_LEN, ML_SEED_LEN, ML_SIG_LEN, MlDsa87};
use crate::Error;

/// ML-DSA-87 from the `ml-dsa` crate.
pub(crate) enum RustCryptoMlDsa87 {}

type P87 = ml_dsa::MlDsa87;

/// The expanded signing key (about 46 KiB), boxed so that moving a key never copies its secret
/// polynomials across stack frames.
pub(crate) struct MlKey(Box<ExpandedSigningKey<P87>>);

// `ExpandedSigningKey` zeroizes itself on drop (the `zeroize` feature), and dropping the box drops it.
impl ZeroizeOnDrop for MlKey {}

// Compile-time guard: the marker impl above is sound only while `ml-dsa`'s `zeroize` feature makes
// the expanded key zeroize itself on drop. Dropping that feature fails compilation here.
const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ExpandedSigningKey<P87>>();
};

/// `sigDecode` (FIPS 204, Algorithm 27): `HintBitUnpack`'s checks and the `‖z‖∞ < γ₁ − β` bound,
/// plus a re-encoding check that rules out any other non-canonical encoding.
fn decode_signature_strict(sig: &[u8; ML_SIG_LEN]) -> Option<Signature<P87>> {
    let enc = EncodedSignature::<P87>::from(*sig);
    let sigma = Signature::<P87>::decode(&enc)?;
    (sigma.encode() == enc).then_some(sigma)
}

impl MlDsa87 for RustCryptoMlDsa87 {
    type SigningKey = MlKey;

    fn keygen(xi: &[u8; ML_SEED_LEN]) -> (Self::SigningKey, [u8; ML_PK_LEN]) {
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        seed.copy_from_slice(xi);
        let sk = MlKey(Box::new(ExpandedSigningKey::<P87>::from_seed(&seed)));
        // The crate's public API has no way to keep the verifying key that `from_seed` computes
        // alongside an expanded key, so it is derived again here.
        let pk: [u8; ML_PK_LEN] = sk.0.verifying_key().encode().into();
        (sk, pk)
    }

    fn sign_hedged<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error> {
        let sig =
            sk.0.sign_randomized(msg, ctx, rng)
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
        let sig =
            sk.0.sign_deterministic(msg, ctx)
                .map_err(|_| Error::SigningFailed)?;
        out.copy_from_slice(&sig.encode());
        Ok(())
    }

    fn verify(pk: &[u8; ML_PK_LEN], msg: &[u8], ctx: &[u8], sig: &[u8; ML_SIG_LEN]) -> bool {
        // The cheap encoding checks come first, before the public key's matrix is expanded.
        let Some(sigma) = decode_signature_strict(sig) else {
            return false;
        };
        // pkDecode accepts every byte string of the right length; re-encoding guards that.
        let pk_enc = EncodedVerifyingKey::<P87>::from(*pk);
        let vk = VerifyingKey::<P87>::decode(&pk_enc);
        if vk.encode() != pk_enc {
            return false;
        }
        vk.verify_with_context(msg, ctx, &sigma)
    }

    #[cfg(test)]
    fn kat_sign_expanded<R: CryptoRng + ?Sized>(
        expanded_sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rng: Option<&mut R>,
        out: &mut [u8; ML_SIG_LEN],
    ) -> Result<(), Error> {
        let enc = ml_dsa::ExpandedSigningKeyBytes::<P87>::try_from(expanded_sk)
            .map_err(|_| Error::SecretKeyLength)?;
        #[allow(deprecated)] // `skDecode`: only the ACVP vectors use expanded keys
        let sk = MlKey(Box::new(ExpandedSigningKey::<P87>::from_expanded(&enc)));
        match rng {
            Some(rng) => Self::sign_hedged(&sk, msg, ctx, rng, out),
            None => Self::sign_deterministic(&sk, msg, ctx, out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ML-DSA-87: `c̃` is 64 bytes, then `z`, whose coefficients are packed as `γ₁ − z` in 20 bits.
    const GAMMA1: u32 = 1 << 19;
    const BETA: u32 = 120; // τ·η = 60·2

    /// Sets the first coefficient of `z` to `γ₁ − v`.
    fn set_first_z(sig: &mut [u8; ML_SIG_LEN], v: u32) {
        let v = v.to_le_bytes();
        sig[64] = v[0];
        sig[65] = v[1];
        sig[66] = (sig[66] & 0xf0) | (v[2] & 0x0f);
    }

    /// `‖z‖∞ < γ₁ − β` is enforced at exactly the boundary, on both signs.
    #[test]
    fn z_norm_boundary() {
        let (sk, _) = RustCryptoMlDsa87::keygen(&[7; 32]);
        let mut sig = [0u8; ML_SIG_LEN];
        RustCryptoMlDsa87::sign_deterministic(&sk, b"m", b"", &mut sig).unwrap();
        assert!(decode_signature_strict(&sig).is_some());
        for (v, ok) in [
            (BETA, false),                 // z = γ₁ − β
            (BETA + 1, true),              // z = γ₁ − β − 1
            (2 * GAMMA1 - BETA, false),    // z = −(γ₁ − β)
            (2 * GAMMA1 - BETA - 1, true), // z = −(γ₁ − β − 1)
            (0, false),                    // z = γ₁
        ] {
            let mut s = sig;
            set_first_z(&mut s, v);
            assert_eq!(decode_signature_strict(&s).is_some(), ok, "γ₁ − z = {v}");
        }
    }
}

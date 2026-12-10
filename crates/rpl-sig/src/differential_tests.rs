//! A differential test of the ML-DSA-87 backend against AWS-LC (`aws-lc-rs`), an independent
//! implementation. Native only; `aws-lc-rs` is a dev-dependency and never shipped.
//!
//! AWS-LC's API signs and verifies with the empty context string and signs hedged only, so the
//! cross-checks use `ctx = ""`: keygen from the same seed `ξ`, each library verifying the other's
//! signatures (ours deterministic and hedged, AWS-LC's hedged), both rejecting the same tampered
//! signatures, and one composite signature whose ML-DSA half AWS-LC made.

use alloc::vec::Vec;

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

use crate::backend::{ML_PK_LEN, ML_SIG_LEN, Ml, MlDsa87};
use crate::{Algorithm, SigningKey, verify};

fn aws_verifies(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ML_DSA_87, pk)
        .verify(msg, sig)
        .is_ok()
}

#[test]
fn ml_dsa_87_agrees_with_aws_lc() {
    let mut rng = StdRng::seed_from_u64(0xd1ff);
    for i in 0..24 {
        let xi: [u8; 32] = rng.random();
        let len = rng.random_range(0..1024);
        let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();

        // The same seed gives the same public key.
        let aws = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &xi).unwrap();
        let (ours, pk) = Ml::keygen(&xi);
        assert_eq!(aws.public_key().as_ref(), pk.as_slice(), "keygen, case {i}");

        // AWS-LC verifies our deterministic and hedged signatures ...
        let mut det = [0u8; ML_SIG_LEN];
        Ml::sign_deterministic(&ours, &msg, b"", &mut det).unwrap();
        assert!(
            aws_verifies(&pk, &msg, &det),
            "ours (deterministic), case {i}"
        );
        let mut hedged = [0u8; ML_SIG_LEN];
        Ml::sign_hedged(&ours, &msg, b"", &mut rng, &mut hedged).unwrap();
        assert!(aws_verifies(&pk, &msg, &hedged), "ours (hedged), case {i}");

        // ... and we verify AWS-LC's.
        let mut theirs = [0u8; ML_SIG_LEN];
        assert_eq!(aws.sign(&msg, &mut theirs).unwrap(), ML_SIG_LEN);
        assert!(Ml::verify(&pk, &msg, b"", &theirs), "AWS-LC's, case {i}");

        // Both reject the same tampered signatures, and a signature under another context.
        for sig in [det, theirs] {
            let mut bad = sig;
            let at = rng.random_range(0..ML_SIG_LEN);
            bad[at] ^= 1 << rng.random_range(0..8);
            assert!(!aws_verifies(&pk, &msg, &bad), "AWS-LC, flipped byte {at}");
            assert!(!Ml::verify(&pk, &msg, b"", &bad), "ours, flipped byte {at}");
        }
        let mut with_ctx = [0u8; ML_SIG_LEN];
        Ml::sign_deterministic(&ours, &msg, b"ctx", &mut with_ctx).unwrap();
        assert!(
            !aws_verifies(&pk, &msg, &with_ctx),
            "context ignored, case {i}"
        );
    }
}

/// A composite signature whose ML-DSA half AWS-LC made verifies under the composite verifier.
#[test]
fn composite_accepts_an_aws_lc_ml_dsa_half() {
    let alg = Algorithm::MlDsa87SlhDsaSha2_128f;
    let xi = [3u8; 32];
    let key = SigningKey::from_seeds(alg, &xi, &[4; 16], &[5; 16], &[6; 16]).unwrap();
    let pk = key.public_key().as_bytes();
    let aws = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &xi).unwrap();
    assert_eq!(aws.public_key().as_ref(), &pk[..ML_PK_LEN]);

    let msg = b"cross-implementation";
    let mut sig = key.sign_deterministic(msg, b"").unwrap();
    aws.sign(msg, &mut sig[..ML_SIG_LEN]).unwrap();
    assert_eq!(verify(alg, pk, msg, b"", &sig), Ok(()));
}

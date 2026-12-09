//! Property tests: random messages and contexts round-trip, any change to the message or
//! context is rejected, and verification never panics on arbitrary input, including a valid
//! ML-DSA half followed by arbitrary SLH-DSA bytes (so the SLH-DSA verifier is reached). Case
//! counts are small because SLH-DSA signing is slow.

use std::sync::LazyLock;

use proptest::prelude::*;
use rand::{SeedableRng, rngs::StdRng};
use rpl_sig::{Algorithm, MAX_CONTEXT_LEN, ML_DSA_87_SIGNATURE_LEN, SigningKey, verify};

static KEYS: LazyLock<Vec<SigningKey>> = LazyLock::new(|| {
    let mut rng = StdRng::seed_from_u64(0x5eed);
    Algorithm::ALL
        .into_iter()
        .map(|alg| SigningKey::generate(alg, &mut rng))
        .collect()
});

const MSG: &[u8] = b"fixed message";
const CTX: &[u8] = b"fixed context";

/// One deterministic signature per key over `MSG` and `CTX`.
static SIGS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    KEYS.iter()
        .map(|k| k.sign_deterministic(MSG, CTX).unwrap())
        .collect()
});

fn alg_index() -> impl Strategy<Value = usize> {
    0..Algorithm::ALL.len()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(36))]

    #[test]
    fn random_messages_and_contexts_round_trip(
        i in alg_index(),
        msg in proptest::collection::vec(any::<u8>(), 0..2048),
        ctx in proptest::collection::vec(any::<u8>(), 0..=MAX_CONTEXT_LEN),
        seed in any::<u64>(),
        flip in any::<usize>(),
    ) {
        let key = &KEYS[i];
        let pk = key.public_key();
        let sig = key.sign(&msg, &ctx, &mut StdRng::seed_from_u64(seed)).unwrap();
        prop_assert_eq!(sig.len(), key.algorithm().signature_len());
        prop_assert_eq!(pk.verify(&msg, &ctx, &sig), Ok(()));

        // Any one-bit change to the message, context or signature is rejected.
        if !msg.is_empty() {
            let mut m = msg.clone();
            m[flip % msg.len()] ^= 1 << (flip % 8);
            prop_assert!(pk.verify(&m, &ctx, &sig).is_err());
        }
        if !ctx.is_empty() {
            let mut c = ctx.clone();
            c[flip % ctx.len()] ^= 1 << (flip % 8);
            prop_assert!(pk.verify(&msg, &c, &sig).is_err());
        }
        let mut s = sig.clone();
        s[flip % sig.len()] ^= 1 << (flip % 8);
        prop_assert!(pk.verify(&msg, &ctx, &s).is_err());
    }

    #[test]
    fn verify_never_panics_on_arbitrary_input(
        code in 1u16..=3,
        pk in proptest::collection::vec(any::<u8>(), 0..3000),
        sig_len_delta in -2isize..=2,
        sig_fill in any::<u64>(),
        msg in proptest::collection::vec(any::<u8>(), 0..64),
        ctx in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let alg = Algorithm::try_from(code).unwrap();
        // Arbitrary bytes at (and around) the exact lengths, so they reach the decoders.
        let mut pk = pk;
        if pk.len() % 2 == 0 {
            pk.resize(alg.public_key_len(), 0x5a);
        }
        let len = alg.signature_len().saturating_add_signed(sig_len_delta);
        let mut sig = vec![0u8; len];
        rand::Rng::fill_bytes(&mut StdRng::seed_from_u64(sig_fill), &mut sig);
        prop_assert!(verify(alg, &pk, &msg, &ctx, &sig).is_err());
    }

    #[test]
    fn a_valid_ml_dsa_half_with_arbitrary_slh_dsa_bytes_is_rejected(
        i in alg_index(),
        fill in any::<u64>(),
        keep_prefix in 0usize..64,
    ) {
        let key = &KEYS[i];
        let mut sig = SIGS[i].clone();
        prop_assert_eq!(key.public_key().verify(MSG, CTX, &sig), Ok(()));
        // Replace the SLH-DSA half, except possibly a prefix of it (its randomizer `R` and the
        // start of the FORS signature), with arbitrary bytes.
        let slh = &mut sig[ML_DSA_87_SIGNATURE_LEN + keep_prefix..];
        rand::Rng::fill_bytes(&mut StdRng::seed_from_u64(fill), slh);
        prop_assert!(key.public_key().verify(MSG, CTX, &sig).is_err());
    }
}

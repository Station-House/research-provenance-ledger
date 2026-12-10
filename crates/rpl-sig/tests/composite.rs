//! The composite construction, its encodings, and every rejection the verifier must make.

use std::collections::BTreeSet;

use rand::{SeedableRng, rngs::StdRng};
use rpl_sig::{
    Algorithm, Error, MAX_CONTEXT_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
    PublicKey, SigningKey, verify,
};
use sha2::{Digest, Sha256};

const MSG: &[u8] = b"composite test message";
const CTX: &[u8] = b"composite test context";

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

/// A key from fixed seeds: `ξ = [x; 32]`, `SK.seed = [x+1; n]`, `SK.prf = [x+2; n]`,
/// `PK.seed = [x+3; n]`.
fn key(alg: Algorithm, x: u8) -> SigningKey {
    let n = alg.slh_dsa_n();
    SigningKey::from_seeds(
        alg,
        &[x; 32],
        &vec![x + 1; n],
        &vec![x + 2; n],
        &vec![x + 3; n],
    )
    .unwrap()
}

fn sign(key: &SigningKey, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    key.sign(msg, ctx, &mut rng(7)).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Codes and sizes

#[test]
fn codes_round_trip_and_unknown_codes_are_rejected() {
    for (alg, code) in Algorithm::ALL.into_iter().zip(1u16..) {
        assert_eq!(alg.code(), code);
        assert_eq!(u16::from(alg), code);
        assert_eq!(Algorithm::try_from(code), Ok(alg));
    }
    for code in [0, 4, 5, 0x0100, u16::MAX] {
        assert_eq!(Algorithm::try_from(code), Err(Error::UnknownAlgorithm));
    }
}

#[test]
fn sizes_match_fips_204_and_205() {
    use Algorithm::*;
    assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
    let table = [
        (MlDsa87SlhDsaSha2_128s, 16, 2624, 4627 + 7856, 96),
        (MlDsa87SlhDsaSha2_192s, 24, 2640, 4627 + 16224, 128),
        (MlDsa87SlhDsaSha2_128f, 16, 2624, 4627 + 17088, 96),
    ];
    for (alg, n, pk, sig, sk) in table {
        assert_eq!(alg.slh_dsa_n(), n, "{alg:?}");
        assert_eq!(alg.public_key_len(), pk, "{alg:?}");
        assert_eq!(alg.signature_len(), sig, "{alg:?}");
        assert_eq!(alg.secret_key_len(), sk, "{alg:?}");
        let k = key(alg, 1);
        assert_eq!(k.public_key().as_bytes().len(), pk);
        assert_eq!(k.to_bytes().len(), sk);
        assert_eq!(sign(&k, MSG, CTX).len(), sig);
        assert_eq!(k.sign_deterministic(MSG, CTX).unwrap().len(), sig);
    }
}

// ---------------------------------------------------------------------------------------------
// The construction

/// The composite signature is exactly `ML-DSA-87.Sign(sk1, M, ctx) ‖ SLH-DSA.Sign(sk2, M, ctx)`,
/// computed independently with the `RustCrypto` crates' pure, context-string APIs: no pre-hash and
/// no framing of `M`.
#[cfg(all(feature = "rustcrypto-ml-dsa", feature = "rustcrypto-slh-dsa"))]
#[test]
fn composite_is_the_concatenation_of_pure_fips_signatures() {
    fn check<S: slh_dsa::ParameterSet>(alg: Algorithm) {
        let k = key(alg, 9);
        let n = alg.slh_dsa_n();
        let ml = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&[9u8; 32].into());
        let slh =
            slh_dsa::SigningKey::<S>::slh_keygen_internal(&vec![10; n], &vec![11; n], &vec![12; n]);
        let mut expected = ml.sign_deterministic(MSG, CTX).unwrap().encode().to_vec();
        expected.extend_from_slice(
            &slh.try_sign_with_context(MSG, CTX, None)
                .unwrap()
                .to_bytes(),
        );
        assert_eq!(k.sign_deterministic(MSG, CTX).unwrap(), expected, "{alg:?}");

        let mut pk = ml.verifying_key().encode().to_vec();
        pk.extend_from_slice(&slh.as_ref().to_bytes());
        assert_eq!(k.public_key().as_bytes(), pk.as_slice(), "{alg:?}");

        // A hedged composite signature verifies half by half with the crates' own verifiers.
        let sig = sign(&k, MSG, CTX);
        let (ml_sig, slh_sig) = sig.split_at(ML_DSA_87_SIGNATURE_LEN);
        let ml_sig = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(ml_sig).unwrap();
        assert!(ml.verifying_key().verify_with_context(MSG, CTX, &ml_sig));
        let slh_sig = slh_dsa::Signature::<S>::try_from(slh_sig).unwrap();
        slh.as_ref()
            .try_verify_with_context(MSG, CTX, &slh_sig)
            .unwrap();
    }
    check::<slh_dsa::Sha2_128s>(Algorithm::MlDsa87SlhDsaSha2_128s);
    check::<slh_dsa::Sha2_192s>(Algorithm::MlDsa87SlhDsaSha2_192s);
    check::<slh_dsa::Sha2_128f>(Algorithm::MlDsa87SlhDsaSha2_128f);
}

/// Pinned SHA-256 digests of the public key and the deterministic signature for fixed seeds
/// (`key(alg, 1)`, `MSG`, `CTX`). These are regression values produced by this crate, not
/// external vectors: any backend must reproduce them.
#[test]
fn regression_digests() {
    let pinned = [
        (
            Algorithm::MlDsa87SlhDsaSha2_128s,
            "4fe9b039745a194936289a4e2270a6fe32602c728e2f2215b3bc5763bd4da806",
            "1dec5491af2bd4ca05b65e90deb5a15d23c1c388a98f692d768db3899952304f",
        ),
        (
            Algorithm::MlDsa87SlhDsaSha2_192s,
            "b321c5e35357fff52d02bb2e25ef9359cb580b7aa72526cbaac09fd4e3de3bdb",
            "17b3f8284b67b7ff63cd8fb53bf9a49f044e18cae0e3bf9e72bc57874d9a6e33",
        ),
        (
            Algorithm::MlDsa87SlhDsaSha2_128f,
            "e20bc71f3366b2186a96db72180a3ddc483822365ed0da4e0a4bee28f7211f70",
            "03d7fafb1677b3b46b742aae4ff3d711ff111666e846c5919dca9af61ffdc4cd",
        ),
    ];
    let hex = |b: &[u8]| -> String {
        use std::fmt::Write;
        Sha256::digest(b).iter().fold(String::new(), |mut s, x| {
            write!(s, "{x:02x}").unwrap();
            s
        })
    };
    for (alg, pk, sig) in pinned {
        let k = key(alg, 1);
        assert_eq!(hex(k.public_key().as_bytes()), pk, "{alg:?}");
        assert_eq!(
            hex(&k.sign_deterministic(MSG, CTX).unwrap()),
            sig,
            "{alg:?}"
        );
    }
}

#[test]
fn sign_and_verify_round_trip() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let pk = k.public_key();
        let sig = sign(&k, MSG, CTX);
        assert_eq!(verify(alg, pk.as_bytes(), MSG, CTX, &sig), Ok(()));
        assert_eq!(pk.verify(MSG, CTX, &sig), Ok(()));
        let det = k.sign_deterministic(MSG, CTX).unwrap();
        assert_eq!(pk.verify(MSG, CTX, &det), Ok(()));
        // An empty message and an empty context, and the longest context.
        assert_eq!(pk.verify(b"", b"", &sign(&k, b"", b"")), Ok(()));
        let ctx = [0xa5; MAX_CONTEXT_LEN];
        assert_eq!(pk.verify(MSG, &ctx, &sign(&k, MSG, &ctx)), Ok(()));
    }
}

#[test]
fn deterministic_signing_is_deterministic_and_hedged_signing_is_not() {
    let k = key(Algorithm::MlDsa87SlhDsaSha2_128f, 1);
    assert_eq!(
        k.sign_deterministic(MSG, CTX),
        k.sign_deterministic(MSG, CTX)
    );
    let a = k.sign(MSG, CTX, &mut rng(1)).unwrap();
    let b = k.sign(MSG, CTX, &mut rng(2)).unwrap();
    // Both halves differ: each draws its own randomness.
    assert_ne!(a[..ML_DSA_87_SIGNATURE_LEN], b[..ML_DSA_87_SIGNATURE_LEN]);
    assert_ne!(a[ML_DSA_87_SIGNATURE_LEN..], b[ML_DSA_87_SIGNATURE_LEN..]);
    // The same randomness gives the same signature.
    assert_eq!(a, k.sign(MSG, CTX, &mut rng(1)).unwrap());
}

#[test]
fn generate_draws_its_seeds_from_the_rng() {
    for alg in Algorithm::ALL {
        let a = SigningKey::generate(alg, &mut rng(3));
        let b = SigningKey::generate(alg, &mut rng(3));
        let c = SigningKey::generate(alg, &mut rng(4));
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
        assert_eq!(a.algorithm(), alg);
        assert_eq!(a.public_key().verify(MSG, CTX, &sign(&a, MSG, CTX)), Ok(()));
    }
}

// ---------------------------------------------------------------------------------------------
// Key encodings

#[test]
fn secret_key_encoding_round_trips() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let bytes = k.to_bytes();
        let n = alg.slh_dsa_n();
        // ξ ‖ SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root
        assert_eq!(bytes[..32], [1; 32]);
        assert_eq!(bytes[32..32 + n], vec![2; n]);
        assert_eq!(bytes[32 + n..32 + 2 * n], vec![3; n]);
        assert_eq!(bytes[32 + 2 * n..32 + 3 * n], vec![4; n]);
        assert_eq!(
            bytes[32 + 2 * n..],
            k.public_key().as_bytes()[ML_DSA_87_PUBLIC_KEY_LEN..]
        );
        let k2 = SigningKey::from_bytes(alg, &bytes).unwrap();
        assert_eq!(k2.public_key(), k.public_key());
        assert_eq!(
            k2.sign_deterministic(MSG, CTX),
            k.sign_deterministic(MSG, CTX)
        );
    }
}

#[test]
fn malformed_secret_keys_are_rejected() {
    for alg in Algorithm::ALL {
        let bytes = key(alg, 1).to_bytes().to_vec();
        let n = alg.slh_dsa_n();
        for len in [0, bytes.len() - 1, bytes.len() + 1] {
            let mut b = bytes.clone();
            b.resize(len, 0);
            assert_eq!(
                SigningKey::from_bytes(alg, &b).unwrap_err(),
                Error::SecretKeyLength
            );
        }
        // A secret key of another code's length.
        for other in Algorithm::ALL {
            if other.secret_key_len() != alg.secret_key_len() {
                let b = key(other, 1).to_bytes();
                assert_eq!(
                    SigningKey::from_bytes(alg, &b).unwrap_err(),
                    Error::SecretKeyLength
                );
            }
        }
        // A tampered PK.seed or PK.root no longer matches the key the seeds derive.
        for i in [32 + 2 * n, 32 + 3 * n, bytes.len() - 1] {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert_eq!(
                SigningKey::from_bytes(alg, &b).unwrap_err(),
                Error::InconsistentSecretKey,
                "{alg:?} byte {i}"
            );
        }
    }
}

#[test]
fn wrong_seed_lengths_are_rejected() {
    for alg in Algorithm::ALL {
        let n = alg.slh_dsa_n();
        for (a, b, c) in [(n - 1, n, n), (n, n + 1, n), (n, n, 0), (32, 32, 32)] {
            if (a, b, c) == (n, n, n) {
                continue;
            }
            let r = SigningKey::from_seeds(alg, &[0; 32], &vec![0; a], &vec![0; b], &vec![0; c]);
            assert_eq!(r.unwrap_err(), Error::SeedLength, "{alg:?} {a} {b} {c}");
        }
    }
}

#[test]
fn public_key_from_bytes_checks_the_length() {
    for alg in Algorithm::ALL {
        let pk = key(alg, 1).public_key().as_bytes().to_vec();
        let parsed = PublicKey::from_bytes(alg, &pk).unwrap();
        assert_eq!(parsed.algorithm(), alg);
        assert_eq!(parsed.as_bytes(), pk.as_slice());
        for len in [0, pk.len() - 1, pk.len() + 1] {
            let mut b = pk.clone();
            b.resize(len, 0);
            assert_eq!(PublicKey::from_bytes(alg, &b), Err(Error::PublicKeyLength));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Negative tests: the verifier must reject all of these.

/// Each half alone is valid, with the other half garbage (all zeros, all ones, pseudo-random,
/// or a single flipped bit).
#[test]
fn each_half_alone_is_not_enough() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let pk = k.public_key();
        let sig = sign(&k, MSG, CTX);
        let garbage = |len: usize| -> Vec<Vec<u8>> {
            let mut noise = vec![0u8; len];
            rand::Rng::fill_bytes(&mut rng(5), &mut noise);
            vec![vec![0; len], vec![0xff; len], noise]
        };
        let (ml, slh) = sig.split_at(ML_DSA_87_SIGNATURE_LEN);
        for g in garbage(slh.len()) {
            let forged = [ml, &g].concat();
            assert_eq!(
                pk.verify(MSG, CTX, &forged),
                Err(Error::InvalidSignature),
                "{alg:?}"
            );
        }
        for g in garbage(ml.len()) {
            let forged = [&g, slh].concat();
            assert_eq!(
                pk.verify(MSG, CTX, &forged),
                Err(Error::InvalidSignature),
                "{alg:?}"
            );
        }
        for i in [
            0,
            ML_DSA_87_SIGNATURE_LEN - 1,
            ML_DSA_87_SIGNATURE_LEN,
            sig.len() - 1,
        ] {
            let mut forged = sig.clone();
            forged[i] ^= 0x01;
            assert_eq!(
                pk.verify(MSG, CTX, &forged),
                Err(Error::InvalidSignature),
                "{alg:?} {i}"
            );
        }
        // Each half alone also fails under a public key whose other half is someone else's.
        let other = key(alg, 50).public_key().as_bytes().to_vec();
        let pk_bytes = pk.as_bytes();
        let mixed_ml = [
            &pk_bytes[..ML_DSA_87_PUBLIC_KEY_LEN],
            &other[ML_DSA_87_PUBLIC_KEY_LEN..],
        ];
        let mixed_slh = [
            &other[..ML_DSA_87_PUBLIC_KEY_LEN],
            &pk_bytes[ML_DSA_87_PUBLIC_KEY_LEN..],
        ];
        for mixed in [mixed_ml.concat(), mixed_slh.concat()] {
            assert_eq!(
                verify(alg, &mixed, MSG, CTX, &sig),
                Err(Error::InvalidSignature)
            );
        }
    }
}

/// Halves taken from signatures over two different messages don't combine.
#[test]
fn halves_swapped_between_two_messages_are_rejected() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let pk = k.public_key();
        let (m1, m2) = (b"first message".as_slice(), b"second message".as_slice());
        let (s1, s2) = (sign(&k, m1, CTX), sign(&k, m2, CTX));
        let ml1_slh2 = [
            &s1[..ML_DSA_87_SIGNATURE_LEN],
            &s2[ML_DSA_87_SIGNATURE_LEN..],
        ]
        .concat();
        let ml2_slh1 = [
            &s2[..ML_DSA_87_SIGNATURE_LEN],
            &s1[ML_DSA_87_SIGNATURE_LEN..],
        ]
        .concat();
        for forged in [&ml1_slh2, &ml2_slh1] {
            for m in [m1, m2] {
                assert_eq!(
                    pk.verify(m, CTX, forged),
                    Err(Error::InvalidSignature),
                    "{alg:?}"
                );
            }
        }
        // The halves in the opposite order are not a signature either.
        let reversed = [
            &s1[ML_DSA_87_SIGNATURE_LEN..],
            &s1[..ML_DSA_87_SIGNATURE_LEN],
        ]
        .concat();
        assert!(pk.verify(m1, CTX, &reversed).is_err(), "{alg:?}");
    }
}

#[test]
fn a_wrong_context_is_rejected() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let pk = k.public_key();
        let sig = sign(&k, MSG, CTX);
        let mut longer = CTX.to_vec();
        longer.push(0);
        for ctx in [
            b"".as_slice(),
            b"composite test contexT",
            &CTX[..CTX.len() - 1],
            &longer,
        ] {
            assert_eq!(
                pk.verify(MSG, ctx, &sig),
                Err(Error::InvalidSignature),
                "{alg:?}"
            );
        }
        // Signed with the empty context, verified with a non-empty one.
        let sig = sign(&k, MSG, b"");
        assert_eq!(
            pk.verify(MSG, b"\0", &sig),
            Err(Error::InvalidSignature),
            "{alg:?}"
        );
        // Context and message are not interchangeable.
        let sig = sign(&k, b"ab", b"");
        assert_eq!(
            pk.verify(b"b", b"a", &sig),
            Err(Error::InvalidSignature),
            "{alg:?}"
        );
    }
}

#[test]
fn a_wrong_message_is_rejected() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let sig = sign(&k, MSG, CTX);
        let mut m = MSG.to_vec();
        m[0] ^= 1;
        assert_eq!(
            k.public_key().verify(&m, CTX, &sig),
            Err(Error::InvalidSignature)
        );
    }
}

/// A signature and key made under one code don't verify as another code.
#[test]
fn a_wrong_code_is_rejected() {
    for made in Algorithm::ALL {
        let k = key(made, 1);
        let pk = k.public_key().as_bytes().to_vec();
        let sig = sign(&k, MSG, CTX);
        for claimed in Algorithm::ALL {
            if claimed == made {
                continue;
            }
            let r = verify(claimed, &pk, MSG, CTX, &sig);
            assert!(r.is_err(), "made {made:?}, claimed {claimed:?}");
            if claimed.public_key_len() == made.public_key_len() {
                assert_eq!(r, Err(Error::SignatureLength), "{made:?} as {claimed:?}");
            } else {
                assert_eq!(r, Err(Error::PublicKeyLength), "{made:?} as {claimed:?}");
            }
        }
    }
    // Codes 1 and 3 share a public-key length, so a code-1 key with the ML-DSA half of a code-1
    // signature padded out to code 3's length must still fail on the SLH-DSA half.
    let (c1, c3) = (
        Algorithm::MlDsa87SlhDsaSha2_128s,
        Algorithm::MlDsa87SlhDsaSha2_128f,
    );
    let k = key(c1, 1);
    let sig = sign(&k, MSG, CTX);
    let mut padded = sig.clone();
    padded.resize(c3.signature_len(), 0);
    assert_eq!(
        verify(c3, k.public_key().as_bytes(), MSG, CTX, &padded),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn lengths_off_by_one_are_rejected() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let pk = k.public_key().as_bytes().to_vec();
        let sig = sign(&k, MSG, CTX);
        let short_sig = &sig[..sig.len() - 1];
        let long_sig = [sig.as_slice(), &[0]].concat();
        assert_eq!(
            verify(alg, &pk, MSG, CTX, short_sig),
            Err(Error::SignatureLength)
        );
        assert_eq!(
            verify(alg, &pk, MSG, CTX, &long_sig),
            Err(Error::SignatureLength)
        );
        let short_pk = &pk[..pk.len() - 1];
        let long_pk = [pk.as_slice(), &[0]].concat();
        assert_eq!(
            verify(alg, short_pk, MSG, CTX, &sig),
            Err(Error::PublicKeyLength)
        );
        assert_eq!(
            verify(alg, &long_pk, MSG, CTX, &sig),
            Err(Error::PublicKeyLength)
        );
        assert_eq!(
            verify(alg, &[], MSG, CTX, &sig),
            Err(Error::PublicKeyLength)
        );
        assert_eq!(verify(alg, &pk, MSG, CTX, &[]), Err(Error::SignatureLength));
        // An ML-DSA-87 signature or key alone.
        let ml_sig = &sig[..ML_DSA_87_SIGNATURE_LEN];
        assert_eq!(
            verify(alg, &pk, MSG, CTX, ml_sig),
            Err(Error::SignatureLength)
        );
        let ml_pk = &pk[..ML_DSA_87_PUBLIC_KEY_LEN];
        assert_eq!(
            verify(alg, ml_pk, MSG, CTX, &sig),
            Err(Error::PublicKeyLength)
        );
    }
}

#[test]
fn a_trailing_byte_is_rejected() {
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        let pk = k.public_key().as_bytes().to_vec();
        let sig = sign(&k, MSG, CTX);
        for b in [0x00, 0x01, 0xff] {
            let mut s = sig.clone();
            s.push(b);
            assert_eq!(verify(alg, &pk, MSG, CTX, &s), Err(Error::SignatureLength));
            let mut p = pk.clone();
            p.push(b);
            assert_eq!(verify(alg, &p, MSG, CTX, &sig), Err(Error::PublicKeyLength));
        }
    }
}

#[test]
fn a_context_over_255_bytes_is_an_error() {
    let ctx = [0u8; MAX_CONTEXT_LEN + 1];
    for alg in Algorithm::ALL {
        let k = key(alg, 1);
        assert_eq!(k.sign(MSG, &ctx, &mut rng(1)), Err(Error::ContextTooLong));
        assert_eq!(k.sign_deterministic(MSG, &ctx), Err(Error::ContextTooLong));
        let sig = sign(&k, MSG, &ctx[..MAX_CONTEXT_LEN]);
        assert_eq!(
            k.public_key().verify(MSG, &ctx, &sig),
            Err(Error::ContextTooLong)
        );
        assert_eq!(
            k.public_key().verify(MSG, &[0; 1000], &sig),
            Err(Error::ContextTooLong)
        );
    }
}

// ---------------------------------------------------------------------------------------------
// ML-DSA hint malleability (FIPS 204, Algorithm 21 HintBitUnpack)

/// ML-DSA-87: ω = 75, k = 8. The hint `h` is the last ω + k bytes of the ML-DSA signature: ω
/// index bytes, then k cumulative cut points.
const OMEGA: usize = 75;
const K: usize = 8;
const H_START: usize = ML_DSA_87_SIGNATURE_LEN - OMEGA - K;

/// The set of hint positions a *lenient* decoder would read (ignoring order, duplicates and the
/// unused tail): if a tampered encoding has the same set, a lenient verifier would accept it.
fn lenient_hint_set(ml_sig: &[u8]) -> BTreeSet<(usize, u8)> {
    let h = &ml_sig[H_START..];
    let mut set = BTreeSet::new();
    let mut start = 0;
    for i in 0..K {
        let end = usize::from(h[OMEGA + i]).min(OMEGA);
        for &j in &h[start.min(end)..end] {
            set.insert((i, j));
        }
        start = end;
    }
    set
}

/// A deterministic signature whose hint has a polynomial with at least two entries and leaves
/// at least one of the ω slots free.
fn signature_with_usable_hint(alg: Algorithm) -> (SigningKey, Vec<u8>, Vec<u8>, usize) {
    let k = key(alg, 1);
    for i in 0u32.. {
        let msg = i.to_be_bytes().to_vec();
        let sig = k.sign_deterministic(&msg, CTX).unwrap();
        let h = &sig[H_START..ML_DSA_87_SIGNATURE_LEN];
        let total = usize::from(h[OMEGA + K - 1]);
        let mut start = 0;
        for p in 0..K {
            let end = usize::from(h[OMEGA + p]);
            if end - start >= 2 && total < OMEGA {
                return (k, msg, sig, p);
            }
            start = end;
        }
    }
    unreachable!()
}

#[test]
fn ml_dsa_hint_malleability_is_rejected() {
    for alg in Algorithm::ALL {
        let (k, msg, sig, poly) = signature_with_usable_hint(alg);
        let pk = k.public_key();
        assert_eq!(pk.verify(&msg, CTX, &sig), Ok(()));
        let original = lenient_hint_set(&sig);
        let h = H_START;
        let start = if poly == 0 {
            0
        } else {
            usize::from(sig[h + OMEGA + poly - 1])
        };
        let end = usize::from(sig[h + OMEGA + poly]);
        let total = usize::from(sig[h + OMEGA + K - 1]);

        // 1. Two indices of one polynomial out of order (they must be strictly increasing).
        let mut swapped = sig.clone();
        swapped.swap(h + start, h + start + 1);

        // 2. A duplicate index: repeat the polynomial's last index in the next slot, shifting the
        //    later indices up by one and every later cut point with them.
        let mut dup = sig.clone();
        dup.copy_within(h + end..h + total, h + end + 1);
        dup[h + end] = sig[h + end - 1];
        for c in poly..K {
            dup[h + OMEGA + c] += 1;
        }

        // 3. A non-zero byte in the unused tail of the index area.
        let mut tail = sig.clone();
        tail[h + OMEGA - 1] = 1;

        for (name, forged) in [("order", &swapped), ("duplicate", &dup), ("tail", &tail)] {
            assert_ne!(forged, &sig, "{name}");
            // Each tampering keeps the hint a lenient decoder would read, so it is a genuine
            // second encoding of the same signature ...
            assert_eq!(lenient_hint_set(forged), original, "{alg:?} {name}");
            // ... and the strict decoder rejects it.
            assert_eq!(
                pk.verify(&msg, CTX, forged),
                Err(Error::InvalidSignature),
                "{alg:?} {name}"
            );
        }

        // 4. Cut points that decrease, or exceed ω.
        let mut cuts = sig.clone();
        cuts[h + OMEGA] = cuts[h + OMEGA + 1].wrapping_add(1);
        let mut over = sig.clone();
        over[h + OMEGA + K - 1] = u8::try_from(OMEGA + 1).unwrap();
        for forged in [&cuts, &over] {
            assert_eq!(
                pk.verify(&msg, CTX, forged),
                Err(Error::InvalidSignature),
                "{alg:?}"
            );
        }
    }
}

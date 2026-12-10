//! Verification against the TEST-ONLY local fixtures (OpenSSL tokens, plus tokens the tests build
//! with the fixture keys): the valid cases, every rejection the brief lists, and genTime floors.

mod common;

use common::{Key, Signer, SigningCert, imprint, local, local_token, pin, tst_info};
use rpl_tsa::{
    Disallowed, HashAlgorithm, SignatureAlgorithm, TimeStampRequest, TsaError, attestations,
    token_from_response, verify_response, verify_token, verify_token_with_certificates,
};

const NONCE: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

fn all_pins() -> Vec<(String, [u8; 32])> {
    [
        "rsa3072",
        "p384",
        "rsa2048",
        "p256",
        "expired",
        "eku-noncritical",
        "eku-extra",
        "ku-bad",
    ]
    .into_iter()
    .map(pin)
    .collect()
}

#[test]
fn requests_match_fixtures() {
    assert_eq!(
        TimeStampRequest::for_checkpoint(common::ORIGIN, 1, &[0; 32], None),
        local("request.tsq")
    );
    assert_eq!(
        TimeStampRequest::for_checkpoint(common::ORIGIN, 1, &[0; 32], Some(NONCE)),
        local("request-nonce.tsq")
    );
}

#[test]
fn rsa3072_response_verifies() {
    let pins = all_pins();
    let a = verify_response(&local("rsa3072.tsr"), &imprint(), &pins, Some(&NONCE)).unwrap();
    assert_eq!(a.authority_index, 0);
    assert_eq!(a.authority_name, "rsa3072");
    assert_eq!(a.cert_sha256, pins[0].1);
    assert_eq!(
        a.signature_algorithm,
        SignatureAlgorithm::RsaPkcs1v15 {
            modulus_bits: 3072,
            hash: HashAlgorithm::Sha256
        }
    );
    assert_eq!(a.policy, "1.2.3.4.1");
    assert_eq!(a.gen_time_ms % 1000, 0, "floored to whole seconds");
    let acc = a.accuracy.unwrap();
    assert_eq!((acc.seconds, acc.millis, acc.micros), (1, 500, 100));
    assert!(a.ordering);
    assert!(a.tsa_name.is_some());
    assert_eq!(a.nonce.as_deref(), Some(&NONCE[..]));
    // The same token without a nonce check, and through the token API.
    let token = local_token("rsa3072");
    assert_eq!(verify_token(&token, &imprint(), &pins, None).unwrap(), a);
}

#[test]
fn p384_token_verifies() {
    let a = verify_token(&local_token("p384"), &imprint(), &all_pins(), None).unwrap();
    assert_eq!(a.authority_index, 1);
    assert_eq!(
        a.signature_algorithm,
        SignatureAlgorithm::EcdsaP384 {
            hash: HashAlgorithm::Sha384
        }
    );
    assert_eq!(a.nonce, None);
    assert!(!a.ordering);
}

#[test]
fn disallowed_algorithms() {
    let pins = all_pins();
    let err = |name: &str| verify_token(&local_token(name), &imprint(), &pins, None).unwrap_err();
    assert_eq!(
        err("rsa2048"),
        TsaError::Disallowed(Disallowed::RsaModulusTooSmall { bits: 2048 })
    );
    assert_eq!(
        err("p256"),
        TsaError::Disallowed(Disallowed::Curve {
            curve: "1.2.840.10045.3.1.7".into()
        })
    );
    assert_eq!(
        err("p384-sha256"),
        TsaError::Disallowed(Disallowed::EcdsaHash {
            hash: HashAlgorithm::Sha256
        })
    );
}

#[test]
fn wrong_imprint_and_wrong_pin() {
    let token = local_token("p384");
    let mut other = imprint();
    other[0] ^= 1;
    assert_eq!(
        verify_token(&token, &other, &all_pins(), None),
        Err(TsaError::ImprintMismatch)
    );
    let pins = vec![pin("rsa3072"), pin("ca")];
    assert!(matches!(
        verify_token(&token, &imprint(), &pins, None),
        Err(TsaError::UnpinnedCertificate { cert_sha256 }) if cert_sha256 == common::pin("p384").1
    ));
    let none: [(&str, [u8; 32]); 0] = [];
    assert!(matches!(
        verify_token(&token, &imprint(), &none, None),
        Err(TsaError::UnpinnedCertificate { .. })
    ));
}

#[test]
fn nonce_mismatch() {
    let pins = all_pins();
    let token = local_token("rsa3072");
    let mut wrong = NONCE;
    wrong[15] ^= 1;
    assert_eq!(
        verify_token(&token, &imprint(), &pins, Some(&wrong)),
        Err(TsaError::NonceMismatch)
    );
    // Leading zeros don't change the integer.
    let mut padded = vec![0, 0];
    padded.extend_from_slice(&NONCE);
    assert!(verify_token(&token, &imprint(), &pins, Some(&padded)).is_ok());
    // A nonce was asked for, and the token has none.
    assert_eq!(
        verify_token(&local_token("p384"), &imprint(), &pins, Some(&NONCE)),
        Err(TsaError::NonceMismatch)
    );
}

#[test]
fn gen_time_outside_validity() {
    let err = verify_token(&local_token("expired"), &imprint(), &all_pins(), None).unwrap_err();
    assert!(
        matches!(
            err,
            TsaError::OutsideValidity {
                not_after_ms: 1_609_459_200_000,
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn validity_boundaries() {
    // The `expired` certificate is valid from 2020-01-01T00:00:00Z to 2021-01-01T00:00:00Z.
    let pins = all_pins();
    let signer = Signer::new(Key::p384("expired"), "expired");
    let at = |t: &str| {
        let tok = common::token(
            &tst_info(&imprint(), t, None),
            &[&signer],
            std::slice::from_ref(&signer.cert),
        );
        verify_token(&tok, &imprint(), &pins, None)
    };
    assert_eq!(
        at("20200101000000Z").unwrap().gen_time_ms,
        1_577_836_800_000
    );
    assert_eq!(
        at("20210101000000Z").unwrap().gen_time_ms,
        1_609_459_200_000
    );
    assert!(matches!(
        at("20210101000000.001Z"),
        Err(TsaError::OutsideValidity { .. })
    ));
    assert!(matches!(
        at("20191231235959.999Z"),
        Err(TsaError::OutsideValidity { .. })
    ));
}

#[test]
fn gen_time_floors() {
    let pins = all_pins();
    for (t, ms) in [
        ("20261210120000Z", 1_796_904_000_000),
        ("20261210120000.5Z", 1_796_904_000_000),
        ("20261210120000.999Z", 1_796_904_000_000),
        ("20261210120059.999999Z", 1_796_904_059_000),
    ] {
        let a = verify_token(&common::p384_token(t), &imprint(), &pins, None).unwrap();
        assert_eq!(a.gen_time_ms, ms, "{t}");
    }
    for bad in [
        "20261210120000.50Z",
        "20261210120000.Z",
        "20261210120000+0100",
        "19691231235959Z",
    ] {
        assert!(
            matches!(
                verify_token(&common::p384_token(bad), &imprint(), &pins, None),
                Err(TsaError::GenTime(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn not_granted_response() {
    let err = token_from_response(&local("rejection.tsr")).unwrap_err();
    assert_eq!(
        err,
        TsaError::NotGranted {
            status: 2,
            text: Some("Message digest algorithm is not supported.".into())
        }
    );
    assert!(verify_response(&local("rejection.tsr"), &imprint(), &all_pins(), None).is_err());
}

#[test]
fn trailing_bytes() {
    let mut token = local_token("p384");
    token.push(0);
    assert_eq!(
        verify_token(&token, &imprint(), &all_pins(), None),
        Err(TsaError::TrailingBytes("ContentInfo"))
    );
    let mut resp = local("p384.tsr");
    resp.extend_from_slice(&[0x05, 0x00]);
    assert_eq!(
        token_from_response(&resp),
        Err(TsaError::TrailingBytes("TimeStampResp"))
    );
}

/// The offset of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .expect("present")
}

#[test]
fn tampered_tst_info() {
    let mut token = local_token("rsa3072");
    let at = find(&token, &imprint()) + 5;
    token[at] ^= 0x01;
    assert_eq!(
        verify_token(&token, &imprint(), &all_pins(), None),
        Err(TsaError::MessageDigestMismatch)
    );
}

#[test]
fn tampered_signed_attributes() {
    // A digit of the signingTime attribute OpenSSL adds: still a valid UTCTime, so only the
    // signature catches it.
    let mut token = local_token("rsa3072");
    let signing_time = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05,
    ];
    let at = find(&token, &signing_time) + signing_time.len() + 2 + 2 + 11; // SET, UTCTime, YYMMDDHHMMS
    assert!(token[at].is_ascii_digit());
    token[at] ^= 0x01;
    assert_eq!(
        verify_token(&token, &imprint(), &all_pins(), None),
        Err(TsaError::BadSignature)
    );
}

#[test]
fn tampered_signature() {
    for name in ["rsa3072", "p384"] {
        let mut token = local_token(name);
        // OpenSSL tokens end with the signature (no unsigned attributes). For ECDSA, flip a
        // byte of `s` (the last INTEGER), keeping the DER intact.
        let last = token.len() - 1;
        token[last] ^= 0x01;
        assert_eq!(
            verify_token(&token, &imprint(), &all_pins(), None),
            Err(TsaError::BadSignature),
            "{name}"
        );
    }
}

#[test]
fn missing_signed_attributes() {
    let mut s = Signer::new(Key::p384("p384"), "p384");
    s.signed_attrs = false;
    let tok = common::token(
        &tst_info(&imprint(), "20261210120000Z", None),
        &[&s],
        std::slice::from_ref(&s.cert),
    );
    assert_eq!(
        verify_token(&tok, &imprint(), &all_pins(), None),
        Err(TsaError::MissingSignedAttributes)
    );
}

#[test]
fn signing_certificate_attribute() {
    let pins = all_pins();
    let build = |mode| {
        let mut s = Signer::new(Key::p384("p384"), "p384");
        s.signing_cert = mode;
        common::token(
            &tst_info(&imprint(), "20261210120000Z", None),
            &[&s],
            std::slice::from_ref(&s.cert),
        )
    };
    assert!(verify_token(&build(SigningCert::V2), &imprint(), &pins, None).is_ok());
    assert!(verify_token(&build(SigningCert::V1), &imprint(), &pins, None).is_ok());
    assert_eq!(
        verify_token(&build(SigningCert::Absent), &imprint(), &pins, None),
        Err(TsaError::MissingSigningCertificate)
    );
    assert_eq!(
        verify_token(&build(SigningCert::Wrong), &imprint(), &pins, None),
        Err(TsaError::SigningCertificateMismatch("ESSCertIDv2 hash"))
    );
    assert_eq!(
        verify_token(
            &build(SigningCert::V2ExplicitSha256),
            &imprint(),
            &pins,
            None
        ),
        Err(TsaError::NotCanonical(
            "ESSCertIDv2 (explicit default SHA-256)"
        ))
    );
}

#[test]
fn two_signer_infos() {
    let a = Signer::new(Key::p384("p384"), "p384");
    let b = Signer::new(Key::rsa("rsa3072", false), "rsa3072");
    let tok = common::token(
        &tst_info(&imprint(), "20261210120000Z", None),
        &[&a, &b],
        &[a.cert.clone(), b.cert.clone()],
    );
    assert_eq!(
        verify_token(&tok, &imprint(), &all_pins(), None),
        Err(TsaError::SignerCount(2))
    );
}

#[test]
fn certificate_profile() {
    let pins = all_pins();
    let tok = |name: &str| {
        let s = Signer::new(Key::p384(name), name);
        common::token(
            &tst_info(&imprint(), "20261210120000Z", None),
            &[&s],
            std::slice::from_ref(&s.cert),
        )
    };
    assert_eq!(
        verify_token(&tok("eku-noncritical"), &imprint(), &pins, None),
        Err(TsaError::ExtendedKeyUsage("not marked critical"))
    );
    assert_eq!(
        verify_token(&tok("eku-extra"), &imprint(), &pins, None),
        Err(TsaError::ExtendedKeyUsage(
            "must be exactly id-kp-timeStamping"
        ))
    );
    assert_eq!(
        verify_token(&tok("ku-bad"), &imprint(), &pins, None),
        Err(TsaError::KeyUsage)
    );
}

#[test]
fn rsa_pss_and_subject_key_identifier() {
    let pins = all_pins();
    let mut s = Signer::new(Key::rsa("rsa3072", true), "rsa3072");
    s.by_ski = true;
    let tok = common::token(
        &tst_info(&imprint(), "20261210120000Z", None),
        &[&s],
        std::slice::from_ref(&s.cert),
    );
    let a = verify_token(&tok, &imprint(), &pins, None).unwrap();
    assert_eq!(
        a.signature_algorithm,
        SignatureAlgorithm::RsaPss {
            modulus_bits: 3072,
            hash: HashAlgorithm::Sha256,
            salt_len: 32
        }
    );
    assert_eq!(a.authority_name, "rsa3072");
}

#[test]
fn out_of_band_certificate() {
    let pins = all_pins();
    let s = Signer::new(Key::p384("p384"), "p384");
    let tok = common::token(&tst_info(&imprint(), "20261210120000Z", None), &[&s], &[]);
    assert_eq!(
        verify_token(&tok, &imprint(), &pins, None),
        Err(TsaError::SignerCertificateNotFound)
    );
    let ca = local("ca.cer");
    assert_eq!(
        verify_token_with_certificates(&tok, &imprint(), &pins, None, &[&ca]),
        Err(TsaError::SignerCertificateNotFound)
    );
    let a = verify_token_with_certificates(&tok, &imprint(), &pins, None, &[&ca, &s.cert]).unwrap();
    assert_eq!(a.authority_name, "p384");
}

#[test]
fn attestations_count_each_authority_once() {
    let pins = all_pins();
    let tokens: Vec<Vec<u8>> = vec![
        local_token("rsa2048"),                // 0: disallowed
        common::p384_token("20261210120000Z"), // 1: p384
        local_token("p384"),                   // 2: p384 again, collapsed
        b"not a token".to_vec(),               // 3: malformed
        local_token("rsa3072"),                // 4: rsa3072
        local_token("expired"),                // 5: outside validity
    ];
    let (atts, errors) = attestations(&tokens, &imprint(), &pins);
    let names: Vec<&str> = atts.iter().map(|a| a.authority_name.as_str()).collect();
    assert_eq!(names, ["p384", "rsa3072"]);
    assert_eq!(
        atts[0].gen_time_ms, 1_796_904_000_000,
        "the first valid p384 token wins"
    );
    let idx: Vec<usize> = errors.iter().map(|(i, _)| *i).collect();
    assert_eq!(idx, [0, 3, 5]);
    assert!(matches!(errors[0].1, TsaError::Disallowed(_)));
    assert!(matches!(errors[1].1, TsaError::Malformed { .. }));
    assert!(matches!(errors[2].1, TsaError::OutsideValidity { .. }));
}

#[test]
fn non_canonical_tst_info() {
    // `ordering` DEFAULT FALSE encoded explicitly: signed correctly, but not DER.
    use common::{null, octets, oid, seq, tlv, uint};
    let tst = seq(&[
        uint(&[1]),
        oid("1.2.3.4.1"),
        seq(&[seq(&[oid(common::SHA256), null()]), octets(&imprint())]),
        uint(&[42]),
        tlv(0x18, b"20261210120000Z"),
        vec![0x01, 0x01, 0x00],
    ]);
    let s = Signer::new(Key::p384("p384"), "p384");
    let tok = common::token(&tst, &[&s], std::slice::from_ref(&s.cert));
    assert_eq!(
        verify_token(&tok, &imprint(), &all_pins(), None),
        Err(TsaError::NotCanonical("TSTInfo"))
    );
}

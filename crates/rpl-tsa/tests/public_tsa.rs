//! Tokens from real public RFC 3161 authorities (fetched 2026-12-10 UTC, see
//! `tests/fixtures/README.md`), each over the public test checkpoint `example.org/rpl-test`,
//! size 1, zero root, requested without a nonce.
//!
//! D51-compliant authorities (RSA-3072+ or P-384) must verify; the others must be rejected with
//! the algorithm error. Each authority is pinned by its signing certificate's SHA-256, taken
//! from its fixture.

mod common;

use common::{fixture, imprint};
use rpl_tsa::{
    Disallowed, HashAlgorithm, SignatureAlgorithm, TsaError, attestations, token_from_response,
    verify_response, verify_token,
};

fn h(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

fn rsa(bits: u32, hash: HashAlgorithm) -> SignatureAlgorithm {
    SignatureAlgorithm::RsaPkcs1v15 {
        modulus_bits: bits,
        hash,
    }
}

/// (fixture, signing-certificate SHA-256, expected outcome).
type Row = (
    &'static str,
    [u8; 32],
    Result<(SignatureAlgorithm, u64), TsaError>,
);

fn table() -> Vec<Row> {
    use HashAlgorithm::{Sha256, Sha384};
    vec![
        (
            "digicert",
            h("2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc"),
            Ok((rsa(4096, Sha256), 1_796_870_512_000)),
        ),
        (
            "sectigo",
            h("d14751ba71cd8883e560166406cf62cd229a5fe91e308d301976feb23ea90156"),
            Ok((rsa(4096, Sha384), 1_796_870_513_000)),
        ),
        (
            "sectigo-qualified",
            h("4ffc3bcb2da5c1623a5e98714df0c4e9ca622db07cb0eb6b2083388a0602029d"),
            Ok((rsa(4096, Sha384), 1_796_870_516_000)),
        ),
        (
            "globalsign",
            h("a08431efedcf2ff28b30bcbfa35155d84435e3306e34323d168d60aaf3c34214"),
            Ok((rsa(3072, Sha384), 1_796_870_516_000)),
        ),
        // Entrust's endpoint answers with Sectigo's signer: the same authority as `sectigo`.
        (
            "entrust",
            h("d14751ba71cd8883e560166406cf62cd229a5fe91e308d301976feb23ea90156"),
            Ok((rsa(4096, Sha384), 1_796_870_519_000)),
        ),
        // genTime 20261210024159.707Z, floored.
        (
            "microsoft",
            h("6cf6097eab57f480e0d28524f44ab0b7505e6c9c79d6e27f305e52c75b2e25c3"),
            Ok((rsa(4096, Sha256), 1_796_870_519_000)),
        ),
        (
            "certum",
            h("85be90e10ad2438d7cc928b6af48b09ab208177cecf8b0126c58d3910525c43c"),
            Ok((rsa(4096, Sha384), 1_796_870_520_000)),
        ),
        (
            "identrust",
            h("01b9bdfaaf79c158db3b8a6ec4806fd504d552c2062bad21663b9143cb73d119"),
            Ok((rsa(4096, Sha256), 1_796_870_521_000)),
        ),
        (
            "quovadis",
            h("e6ff32c83d4ded059d15af72543f47656a13e0fee0cecd714ed1eb17c7cfb71b"),
            Ok((rsa(3072, Sha256), 1_796_870_522_000)),
        ),
        (
            "apple",
            h("e5c45cfb0b0fa0c4b80da6ecf8818b56ab7abfc7143fb667f425714855c8c4fb"),
            Err(TsaError::Disallowed(Disallowed::RsaModulusTooSmall {
                bits: 2048,
            })),
        ),
        (
            "sslcom",
            h("574fea17aafa5e7c6a2b9b08c998b1735e450b3873ca44e6a24ca0930e63f3b0"),
            Err(TsaError::Disallowed(Disallowed::Curve {
                curve: "1.2.840.10045.3.1.7".into(),
            })),
        ),
    ]
}

fn response(name: &str) -> Vec<u8> {
    fixture(&format!("public/{name}.tsr"))
}

#[test]
fn request_fixture_is_ours() {
    assert_eq!(
        rpl_tsa::TimeStampRequest::for_checkpoint(common::ORIGIN, 1, &[0; 32], None),
        fixture("public/request.tsq")
    );
}

#[test]
fn each_authority_meets_or_fails_d51() {
    for (name, pin, expected) in table() {
        let pins = [(name, pin)];
        let got = verify_response(&response(name), &imprint(), &pins, None)
            .map(|a| (a.signature_algorithm, a.gen_time_ms));
        assert_eq!(got, expected, "{name}");
        // Pinned to anything else, the token is refused before its algorithms are looked at.
        let other = [(name, [0u8; 32])];
        assert!(
            matches!(
                verify_response(&response(name), &imprint(), &other, None),
                Err(TsaError::UnpinnedCertificate { cert_sha256 }) if cert_sha256 == pin
            ),
            "{name}"
        );
    }
}

#[test]
fn public_tokens_fail_on_a_different_checkpoint() {
    let other = rpl_tsa::checkpoint_imprint(common::ORIGIN, 2, &[0; 32]);
    for (name, pin, expected) in table() {
        if expected.is_ok() {
            assert_eq!(
                verify_response(&response(name), &other, &[(name, pin)], None),
                Err(TsaError::ImprintMismatch),
                "{name}"
            );
        }
    }
}

#[test]
fn one_attestation_per_public_authority() {
    let mut authorities: Vec<(&str, [u8; 32])> = Vec::new();
    for (name, pin, _) in table() {
        if !authorities.iter().any(|(_, p)| *p == pin) {
            authorities.push((name, pin));
        }
    }
    let tokens: Vec<Vec<u8>> = table()
        .iter()
        .map(|(name, ..)| token_from_response(&response(name)).unwrap())
        .collect();
    let (atts, errors) = attestations(&tokens, &imprint(), &authorities);
    let names: Vec<&str> = atts.iter().map(|a| a.authority_name.as_str()).collect();
    assert_eq!(
        names,
        [
            "digicert",
            "sectigo",
            "sectigo-qualified",
            "globalsign",
            "microsoft",
            "certum",
            "identrust",
            "quovadis"
        ]
    );
    // `entrust` (index 4) verified but counted toward `sectigo`; apple and sslcom failed.
    let failed: Vec<usize> = errors.iter().map(|(i, _)| *i).collect();
    assert_eq!(failed, [9, 10]);
    // The token is what the ledger logs: verifying it alone gives the same attestation.
    for a in &atts {
        let i = table()
            .iter()
            .position(|(n, ..)| *n == a.authority_name)
            .unwrap();
        assert_eq!(
            verify_token(&tokens[i], &imprint(), &authorities, None).as_ref(),
            Ok(a)
        );
    }
}

//! Tokens from real public RFC 3161 authorities (fetched 2026-12-10 UTC, see
//! `tests/fixtures/README.md`), each over the public test checkpoint `example.org/rpl-test`,
//! size 1, zero root, requested without a nonce.
//!
//! D51-compliant authorities (RSA-3072+ or P-384) must verify; the others must be rejected with
//! the algorithm error. Each authority is pinned by its signing certificate's SHA-256, taken
//! from its fixture, and then (the six D61 authorities) by its issuing CA's: those tests also
//! cover `samples/`, one token per authority fetched later the same day (with both of
//! Microsoft's other per-HSM leaves).

mod common;

use common::{fixture, imprint};
use rpl_tsa::{
    Disallowed, HashAlgorithm, IssuerError, PinKind, SignatureAlgorithm, TsaError, attestations,
    attestations_with_pin_kind, token_from_response, verify_response,
    verify_response_with_pin_kind, verify_token, verify_token_with_pin_kind,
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

// =========================================================================
// Issuing-CA pins (`PinKind::IssuingCa`, genesis format 3)
// =========================================================================

/// The six D61 authorities, each pinned by the issuing CA its tokens carry.
fn ca_pinned() -> Vec<(&'static str, [u8; 32])> {
    vec![
        // DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1
        (
            "digicert",
            h("ca0b1554ecd901ea19dcad8749e9f2648c8d6dfcea1add9d2c2109415bb82ccd"),
        ),
        // Sectigo Public Time Stamping CA R41
        (
            "sectigo",
            h("38b52fe70bdde4ecf34d77498d7cbfe48efd83294dca04de01868f7735d2db79"),
        ),
        // GlobalSign Offline R45 Timestamping CA 2025
        (
            "globalsign",
            h("52373a21b95b5e6de12a2bcf0ffb7d6a633b4caad725f64f6236fbe989dbc29e"),
        ),
        // Microsoft Public RSA Timestamping CA 2020
        (
            "microsoft",
            h("36e731cfa9bfd69dafb643809f6dec500902f7197daeaad86ea0159a2268a2b8"),
        ),
        // Certum Timestamping 2021 CA
        (
            "certum",
            h("f882effc16de28d508c092e35825b00242cf963071c279ef09310d9d95784b35"),
        ),
        // TrustID Timestamping CA 6
        (
            "identrust",
            h("33543a2cb830cc879ec1fe9270607e329ff9ae120ba9d8fc2cdb5bfafbd641b3"),
        ),
    ]
}

/// The imprint of the samples' request (`samples/request.tsq`): SHA-256 of 32 random bytes.
const SAMPLE_IMPRINT: &str = "c651f1e88f3c6992e9721719abf1b661035418f2ddcad45214bbd637d8442efc";

/// (fixture, imprint, authority it counts for, signing-certificate SHA-256, genTime floored).
type CaRow = (&'static str, [u8; 32], &'static str, [u8; 32], u64);

const DIGICERT: &str = "2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc";
const SECTIGO: &str = "d14751ba71cd8883e560166406cf62cd229a5fe91e308d301976feb23ea90156";
const GLOBALSIGN: &str = "a08431efedcf2ff28b30bcbfa35155d84435e3306e34323d168d60aaf3c34214";
const CERTUM: &str = "85be90e10ad2438d7cc928b6af48b09ab208177cecf8b0126c58d3910525c43c";
const IDENTRUST: &str = "01b9bdfaaf79c158db3b8a6ec4806fd504d552c2062bad21663b9143cb73d119";
// Microsoft's three per-HSM leaves (nShield ESN 7D00, A500 and 7800): one CA pin covers all.
const MS_7D00: &str = "6cf6097eab57f480e0d28524f44ab0b7505e6c9c79d6e27f305e52c75b2e25c3";
const MS_A500: &str = "37cb8cb9f0bd2e78bad2aa3cac66718947eceae76b4c5cd35f4ca57a52b602b3";
const MS_7800: &str = "d9f566cc3b87460cad9974796d52fb330874086aaaa2cfb79036e65e5057eea3";
/// The rows of [`ca_table`]: `true` for the samples' imprint, `false` for the fixed test
/// checkpoint's.
const CA_ROWS: [(&str, bool, &str, &str, u64); 14] = [
    (
        "public/digicert",
        false,
        "digicert",
        DIGICERT,
        1_796_870_512_000,
    ),
    (
        "public/sectigo",
        false,
        "sectigo",
        SECTIGO,
        1_796_870_513_000,
    ),
    // Entrust's endpoint answers with Sectigo's signer and CA: it counts for `sectigo`.
    (
        "public/entrust",
        false,
        "sectigo",
        SECTIGO,
        1_796_870_519_000,
    ),
    (
        "public/globalsign",
        false,
        "globalsign",
        GLOBALSIGN,
        1_796_870_516_000,
    ),
    (
        "public/microsoft",
        false,
        "microsoft",
        MS_7D00,
        1_796_870_519_000,
    ),
    ("public/certum", false, "certum", CERTUM, 1_796_870_520_000),
    (
        "public/identrust",
        false,
        "identrust",
        IDENTRUST,
        1_796_870_521_000,
    ),
    (
        "samples/digicert-1",
        true,
        "digicert",
        DIGICERT,
        1_796_924_394_000,
    ),
    (
        "samples/sectigo-1",
        true,
        "sectigo",
        SECTIGO,
        1_796_924_407_000,
    ),
    (
        "samples/globalsign-1",
        true,
        "globalsign",
        GLOBALSIGN,
        1_796_924_426_000,
    ),
    // genTime 20261210174040.659Z and 20261210174045.336Z, floored.
    (
        "samples/microsoft-1",
        true,
        "microsoft",
        MS_A500,
        1_796_924_440_000,
    ),
    (
        "samples/microsoft-3",
        true,
        "microsoft",
        MS_7800,
        1_796_924_445_000,
    ),
    (
        "samples/certum-1",
        true,
        "certum",
        CERTUM,
        1_796_924_454_000,
    ),
    (
        "samples/identrust-1",
        true,
        "identrust",
        IDENTRUST,
        1_796_924_469_000,
    ),
];

fn ca_table() -> Vec<CaRow> {
    CA_ROWS
        .into_iter()
        .map(|(file, sample, name, leaf, ms)| {
            let imprint = if sample { h(SAMPLE_IMPRINT) } else { imprint() };
            (file, imprint, name, h(leaf), ms)
        })
        .collect()
}

#[test]
fn sample_request_is_the_sample_imprint() {
    let req = fixture("samples/request.tsq");
    // TimeStampReq: version 1, SHA-256 imprint, certReq; the 32-byte digest at the end, before
    // the certReq BOOLEAN.
    assert_eq!(&req[req.len() - 35..req.len() - 3], h(SAMPLE_IMPRINT));
    assert_eq!(&req[req.len() - 3..], [0x01, 0x01, 0xff]);
}

#[test]
fn real_tokens_verify_under_issuing_ca_pins() {
    let pins = ca_pinned();
    for (file, imprint, name, leaf, gen_time_ms) in ca_table() {
        let response = fixture(&format!("{file}.tsr"));
        let token = token_from_response(&response).unwrap();
        let a = verify_token_with_pin_kind(&token, &imprint, &pins, PinKind::IssuingCa, None, &[])
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        // The response, verified whole under the same pins: the same attestation. Under
        // signing-certificate pins (`verify_response`'s kind) its leaf isn't pinned.
        assert_eq!(
            verify_response_with_pin_kind(&response, &imprint, &pins, PinKind::IssuingCa, None),
            Ok(a.clone()),
            "{file}"
        );
        assert_eq!(
            verify_response_with_pin_kind(
                &response,
                &imprint,
                &pins,
                PinKind::SigningCertificate,
                None
            ),
            verify_response(&response, &imprint, &pins, None),
            "{file}"
        );
        assert_eq!(a.authority_name, name, "{file}");
        assert_eq!(pins[a.authority_index].0, name, "{file}");
        assert_eq!(a.cert_sha256, leaf, "{file}: the leaf the SignerInfo names");
        assert_eq!(a.gen_time_ms, gen_time_ms, "{file}");
        // The same token under leaf pins: its leaf isn't pinned.
        assert!(
            matches!(
                verify_token(&token, &imprint, &pins, None),
                Err(TsaError::UnpinnedCertificate { cert_sha256 }) if cert_sha256 == leaf
            ),
            "{file}"
        );
        // A leaf pinned as if it were a CA: it isn't one, so the token fails closed.
        let leaf_as_ca = [(name, leaf)];
        assert!(
            matches!(
                verify_token_with_pin_kind(&token, &imprint, &leaf_as_ca, PinKind::IssuingCa, None, &[]),
                Err(TsaError::Issuer { cert_sha256, error: IssuerError::SubjectMismatch }) if cert_sha256 == leaf
            ),
            "{file}"
        );
        // Every other authority's CA: none issued this token.
        let others: Vec<_> = pins.iter().filter(|(n, _)| *n != name).copied().collect();
        assert_eq!(
            verify_token_with_pin_kind(&token, &imprint, &others, PinKind::IssuingCa, None, &[]),
            Err(TsaError::NoPinnedIssuer),
            "{file}"
        );
    }
}

#[test]
fn every_real_token_carries_its_issuing_ca() {
    // The publisher asks with certReq (TimeStampRequest::for_checkpoint): each of the six
    // authorities answers with its issuing CA in the token's certificates, which CA pins need.
    for (file, _, name, ..) in ca_table() {
        let token = token_from_response(&fixture(&format!("{file}.tsr"))).unwrap();
        let ca = ca_pinned().into_iter().find(|(n, _)| *n == name).unwrap().1;
        let bag = certificates(&token);
        assert!(
            bag.iter().any(|c| common::sha256(c) == ca),
            "{file}: no issuing CA"
        );
    }
}

#[test]
fn other_public_authorities_fail_under_the_six_ca_pins() {
    // Their CAs aren't pinned (QuoVadis and Sectigo's qualified service have their own CAs;
    // Apple and SSL.com fail D51 anyway).
    for name in ["sectigo-qualified", "quovadis", "apple", "sslcom"] {
        assert_eq!(
            verify_token_with_pin_kind(
                &token_from_response(&response(name)).unwrap(),
                &imprint(),
                &ca_pinned(),
                PinKind::IssuingCa,
                None,
                &[]
            ),
            Err(TsaError::NoPinnedIssuer),
            "{name}"
        );
    }
    // Pinned by their own issuing CAs, both still fail D51, at different checks. Apple's
    // issuing CA ("Apple Timestamp Certification Authority") has an RSA-2048 key itself, so
    // Apple fails on the CA's key; SSL.com's ("SSL.com Timestamping Issuing RSA CA 2") is
    // RSA-4096 and passes, so SSL.com fails on its P-256 leaf.
    let apple_ca = h("66285e2e374d00a8ba3d8d3d04393a48bd16554b284bc88dabec85b479adcd6b");
    let sslcom_ca = h("a06cee4e0f3f70e5307db186eab839d5bcce91bb65c9077099dce31c16bfa5ad");
    let verify_under = |name: &str, ca: [u8; 32]| {
        verify_token_with_pin_kind(
            &token_from_response(&response(name)).unwrap(),
            &imprint(),
            &[(name, ca)],
            PinKind::IssuingCa,
            None,
            &[],
        )
    };
    assert_eq!(
        verify_under("apple", apple_ca),
        Err(TsaError::Issuer {
            cert_sha256: apple_ca,
            error: IssuerError::Key(Disallowed::RsaModulusTooSmall { bits: 2048 }),
        })
    );
    assert_eq!(
        verify_under("sslcom", sslcom_ca),
        Err(TsaError::Disallowed(Disallowed::Curve {
            curve: "1.2.840.10045.3.1.7".into(),
        }))
    );
}

#[test]
fn one_attestation_per_ca_pinned_authority() {
    let files: Vec<&str> = ca_table()
        .iter()
        .filter(|(f, ..)| f.starts_with("public/"))
        .map(|(f, ..)| *f)
        .collect();
    let tokens: Vec<Vec<u8>> = files
        .iter()
        .map(|f| token_from_response(&fixture(&format!("{f}.tsr"))).unwrap())
        .collect();
    let (atts, errors) =
        attestations_with_pin_kind(&tokens, &imprint(), &ca_pinned(), PinKind::IssuingCa);
    let names: Vec<&str> = atts.iter().map(|a| a.authority_name.as_str()).collect();
    // `entrust` verified but counted toward `sectigo`.
    assert_eq!(
        names,
        [
            "digicert",
            "sectigo",
            "globalsign",
            "microsoft",
            "certum",
            "identrust"
        ]
    );
    assert_eq!(errors, vec![]);
    // Under leaf pins, the same list counts nothing.
    let (atts, errors) = attestations(&tokens, &imprint(), &ca_pinned());
    assert_eq!(atts, vec![]);
    assert_eq!(errors.len(), tokens.len());
}

/// The DER certificates in a token's `certificates`.
fn certificates(token: &[u8]) -> Vec<Vec<u8>> {
    use der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};
    // ContentInfo SEQUENCE { contentType, [0] EXPLICIT SignedData SEQUENCE { version,
    // digestAlgorithms, encapContentInfo, [0] IMPLICIT certificates, ... } }
    let ci = der::asn1::AnyRef::from_der(token).unwrap();
    let mut r = SliceReader::new(ci.value()).unwrap();
    let _oid: der::asn1::ObjectIdentifier = r.decode().unwrap();
    let explicit: der::asn1::AnyRef<'_> = r.decode().unwrap();
    let sd = der::asn1::AnyRef::from_der(explicit.value()).unwrap();
    let mut r = SliceReader::new(sd.value()).unwrap();
    for _ in 0..3 {
        let _: der::asn1::AnyRef<'_> = r.decode().unwrap();
    }
    let certs: der::asn1::AnyRef<'_> = r.decode().unwrap();
    assert_eq!(
        certs.tag(),
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0)
        }
    );
    let mut r = SliceReader::new(certs.value()).unwrap();
    let mut out = Vec::new();
    while !r.is_finished() {
        let c: der::asn1::AnyRef<'_> = r.decode().unwrap();
        out.push(c.to_der().unwrap());
    }
    out
}

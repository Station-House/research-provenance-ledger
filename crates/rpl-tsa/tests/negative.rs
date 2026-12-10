//! Negative tests for every rejection branch (review fix round 1, M4), the multi-pin authority
//! list (M1), the input limits (M2) and the minors (m2–m8), on tokens the tests build and sign
//! with the TEST-ONLY fixture keys.

mod common;

use common::{
    ALG_PROTECTION, CONTENT_TYPE, Key, MESSAGE_DIGEST, SHA1, SHA256, SHA384, Signer, SigningCert,
    TST_INFO, attr, cert_ids, ctx, imprint, local, null, octets, oid, pin, seq, sha256, signed,
    standard_attrs, tlv, tst_custom, tst_info, uint,
};
use rpl_tsa::limits::{
    MAX_ATTRIBUTES, MAX_CERTIFICATE_LEN, MAX_CERTIFICATES, MAX_EXTRA_CERTIFICATES,
    MAX_PINS_PER_AUTHORITY, MAX_RESPONSE_LEN, MAX_SIGNER_INFOS, MAX_TOKEN_LEN, MAX_TOKENS,
};
use rpl_tsa::{
    Disallowed, HashAlgorithm, SignatureAlgorithm, TsaError, attestations, token_from_response,
    validate_authorities, verify_token, verify_token_with_certificates,
};

const PSS: &str = "1.2.840.113549.1.1.10";
const MGF1: &str = "1.2.840.113549.1.1.8";

fn pins() -> Vec<(String, [u8; 32])> {
    ["rsa3072", "p384"].into_iter().map(pin).collect()
}

fn tst() -> Vec<u8> {
    tst_info(&imprint(), "20261210120000Z", None)
}

fn verify(token: &[u8]) -> Result<rpl_tsa::TimeAttestation, TsaError> {
    verify_token(token, &imprint(), &pins(), None)
}

fn p384() -> Signer {
    Signer::new(Key::p384("p384"), "p384")
}

fn rsa_pss() -> Signer {
    Signer::new(Key::rsa("rsa3072", true), "rsa3072")
}

fn alg(o: &str) -> Vec<u8> {
    seq(&[oid(o)])
}

// --- RSA-PSS parameters (M3, M4.1) ------------------------------------------------------------

fn pss_with(params: Option<Vec<u8>>) -> Result<rpl_tsa::TimeAttestation, TsaError> {
    let mut s = rsa_pss();
    s.sig_alg = Some(match params {
        None => seq(&[oid(PSS)]),
        Some(p) => seq(&[oid(PSS), p]),
    });
    verify(&signed(&s, &tst()))
}

fn mgf1(hash: &str) -> Vec<u8> {
    ctx(1, &seq(&[oid(MGF1), alg(hash)]))
}

#[test]
fn pss_parameters() {
    let pss = |e: &'static str| Err(TsaError::Disallowed(Disallowed::PssParameters(e)));
    // The well-formed parameters verify.
    assert!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA256)),
            mgf1(SHA256),
            ctx(2, &uint(&[32]))
        ])))
        .is_ok()
    );
    assert_eq!(pss_with(None), pss("absent (SHA-1 defaults)"));
    assert_eq!(
        pss_with(Some(seq(&[mgf1(SHA256), ctx(2, &uint(&[32]))]))),
        pss("SHA-1 default digest")
    );
    assert_eq!(
        pss_with(Some(seq(&[ctx(0, &alg(SHA256)), ctx(2, &uint(&[32]))]))),
        pss("MGF1 with SHA-1 default")
    );
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA256)),
            mgf1(SHA384),
            ctx(2, &uint(&[32]))
        ]))),
        pss("MGF1 digest differs from the signature digest")
    );
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA256)),
            ctx(1, &seq(&[oid("1.2.840.113549.1.1.9"), alg(SHA256)])),
            ctx(2, &uint(&[32])),
        ]))),
        pss("mask generation function is not MGF1")
    );
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA256)),
            mgf1(SHA256),
            ctx(2, &uint(&[32])),
            ctx(3, &uint(&[2])),
        ]))),
        pss("trailer field is not 1")
    );
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA1)),
            mgf1(SHA1),
            ctx(2, &uint(&[32]))
        ]))),
        Err(TsaError::Disallowed(Disallowed::Hash { oid: SHA1.into() }))
    );
    // A PSS digest other than the digestAlgorithm (SHA-256).
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA384)),
            mgf1(SHA384),
            ctx(2, &uint(&[32]))
        ]))),
        Err(TsaError::AlgorithmMismatch(
            "the signature algorithm's digest differs from the digestAlgorithm"
        ))
    );
}

#[test]
fn pss_explicit_defaults_are_not_der() {
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA256)),
            mgf1(SHA256),
            ctx(2, &uint(&[32])),
            ctx(3, &uint(&[1])),
        ]))),
        Err(TsaError::NotCanonical(
            "RSASSA-PSS-params (explicit default trailerField)"
        ))
    );
    assert_eq!(
        pss_with(Some(seq(&[
            ctx(0, &alg(SHA256)),
            mgf1(SHA256),
            ctx(2, &uint(&[20]))
        ]))),
        Err(TsaError::NotCanonical(
            "RSASSA-PSS-params (explicit default saltLength)"
        ))
    );
}

// --- Algorithm agreement (M4.2) ---------------------------------------------------------------

#[test]
fn algorithm_mismatches() {
    let mismatch_key = Err(TsaError::AlgorithmMismatch(
        "the signature algorithm doesn't match the certificate's key",
    ));
    // sha384WithRSAEncryption over a SHA-256 digestAlgorithm.
    let mut s = Signer::new(Key::rsa("rsa3072", false), "rsa3072");
    s.sig_alg = Some(seq(&[oid("1.2.840.113549.1.1.12"), null()]));
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::AlgorithmMismatch(
            "the signature algorithm's digest differs from the digestAlgorithm"
        ))
    );
    // An RSA signature algorithm with a P-384 key, and ECDSA with an RSA key.
    let mut s = p384();
    s.sig_alg = Some(seq(&[oid("1.2.840.113549.1.1.12"), null()]));
    assert_eq!(verify(&signed(&s, &tst())), mismatch_key);
    let mut s = Signer::new(Key::rsa("rsa3072", false), "rsa3072");
    s.sig_alg = Some(alg("1.2.840.10045.4.3.3"));
    assert_eq!(verify(&signed(&s, &tst())), mismatch_key);
    // Ed25519 as the signature algorithm, and SHA-1 as the digest.
    let mut s = p384();
    s.sig_alg = Some(alg("1.3.101.112"));
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::Disallowed(Disallowed::SignatureAlgorithm {
            oid: "1.3.101.112".into()
        }))
    );
    let mut s = p384();
    s.digest_alg = Some(alg(SHA1));
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::Disallowed(Disallowed::Hash { oid: SHA1.into() }))
    );
    // ECDSA parameters must be absent.
    let mut s = p384();
    s.sig_alg = Some(seq(&[oid("1.2.840.10045.4.3.3"), null()]));
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::AlgorithmMismatch(
            "ECDSA parameters must be absent"
        ))
    );
}

#[test]
fn p384_with_sha512_verifies() {
    let s = Signer::new(Key::P384Sha512(p384_key()), "p384");
    let a = verify(&signed(&s, &tst())).unwrap();
    assert_eq!(
        a.signature_algorithm,
        SignatureAlgorithm::EcdsaP384 {
            hash: HashAlgorithm::Sha512
        }
    );
}

fn p384_key() -> p384::ecdsa::SigningKey {
    match Key::p384("p384") {
        Key::P384(k) => k,
        _ => unreachable!(),
    }
}

// --- CMSAlgorithmProtection (M4.3) ------------------------------------------------------------

fn with_protection(value: Vec<u8>) -> Result<rpl_tsa::TimeAttestation, TsaError> {
    let mut s = p384();
    s.extra_attrs.push(attr(ALG_PROTECTION, &[value]));
    verify(&signed(&s, &tst()))
}

/// `[1] IMPLICIT AlgorithmIdentifier` (or `[2]`).
fn implicit_alg(n: u8, o: &str) -> Vec<u8> {
    tlv(0xa0 | n, &oid(o))
}

#[test]
fn cms_algorithm_protection() {
    let ecdsa384 = "1.2.840.10045.4.3.3";
    assert!(with_protection(seq(&[alg(SHA384), implicit_alg(1, ecdsa384)])).is_ok());
    let bad = Err(TsaError::SignedAttribute(
        "CMSAlgorithmProtection doesn't match the SignerInfo",
    ));
    assert_eq!(
        with_protection(seq(&[alg(SHA256), implicit_alg(1, ecdsa384)])),
        bad
    );
    assert_eq!(
        with_protection(seq(&[alg(SHA384), implicit_alg(1, "1.2.840.10045.4.3.4")])),
        bad
    );
    assert_eq!(with_protection(seq(&[alg(SHA384)])), bad);
    assert_eq!(
        with_protection(seq(&[
            alg(SHA384),
            implicit_alg(1, ecdsa384),
            implicit_alg(2, "1.2.840.113549.2.9"),
        ])),
        bad
    );
}

// --- ESSCertID(v2) and issuerSerial (M4.4, m4) ------------------------------------------------

fn with_v2(
    hash_alg: Option<Vec<u8>>,
    hash: Vec<u8>,
    issuer_serial: Option<Vec<u8>>,
) -> Result<rpl_tsa::TimeAttestation, TsaError> {
    let mut s = p384();
    s.signing_cert = SigningCert::V2With {
        hash_alg,
        hash,
        issuer_serial,
    };
    verify(&signed(&s, &tst()))
}

#[test]
fn issuer_serial_must_match() {
    use sha2::Digest;
    let cert = local("p384.cer");
    let (issuer, serial, _) = cert_ids(&cert);
    let h = sha256(&cert).to_vec();
    let is = |names: Vec<Vec<u8>>, serial: Vec<u8>| Some(seq(&[seq(&names), serial]));
    assert!(with_v2(None, h.clone(), is(vec![ctx(4, &issuer)], serial.clone())).is_ok());
    let mismatch = Err(TsaError::SigningCertificateMismatch("issuerSerial"));
    // The subject (not the issuer) as the issuer name.
    let subject = {
        use der::{Decode, Encode};
        let c = x509_cert::Certificate::from_der(&cert).unwrap();
        c.tbs_certificate().subject().to_der().unwrap()
    };
    assert_eq!(
        with_v2(None, h.clone(), is(vec![ctx(4, &subject)], serial.clone())),
        mismatch
    );
    assert_eq!(
        with_v2(None, h.clone(), is(vec![ctx(4, &issuer)], uint(&[9, 9, 9]))),
        mismatch
    );
    assert_eq!(
        with_v2(
            None,
            h.clone(),
            is(vec![ctx(4, &issuer), tlv(0x82, b"tsa.example")], serial)
        ),
        mismatch
    );
    // SHA-384 ESSCertIDv2 verifies; SHA-1 is disallowed.
    assert!(
        with_v2(
            Some(alg(SHA384)),
            sha2::Sha384::digest(&cert).to_vec(),
            None
        )
        .is_ok()
    );
    assert_eq!(
        with_v2(Some(alg(SHA1)), sha1::Sha1::digest(&cert).to_vec(), None),
        Err(TsaError::Disallowed(Disallowed::Hash { oid: SHA1.into() }))
    );
    // m4: SHA-256 with garbage parameters is a parameter error, not the explicit-default one.
    assert_eq!(
        with_v2(Some(seq(&[oid(SHA256), uint(&[1])])), h, None),
        Err(TsaError::AlgorithmMismatch(
            "digest algorithm parameters must be absent or NULL"
        ))
    );
}

// --- Signed attributes (M4.5) -----------------------------------------------------------------

fn with_attrs(
    edit: impl FnOnce(&Signer, &mut Vec<Vec<u8>>),
) -> Result<rpl_tsa::TimeAttestation, TsaError> {
    let mut s = p384();
    let mut attrs = standard_attrs(&s, &tst());
    edit(&s, &mut attrs);
    s.attrs = Some(attrs);
    verify(&signed(&s, &tst()))
}

fn without(type_oid: &str) -> impl FnOnce(&Signer, &mut Vec<Vec<u8>>) {
    let o = oid(type_oid);
    move |_, a: &mut Vec<Vec<u8>>| a.retain(|x| !x.windows(o.len()).any(|w| w == o.as_slice()))
}

#[test]
fn signed_attribute_errors() {
    let missing_ct = with_attrs(without(CONTENT_TYPE));
    assert_eq!(
        missing_ct,
        Err(TsaError::SignedAttribute("content-type is missing"))
    );
    let wrong_ct = with_attrs(|_, a| a[0] = attr(CONTENT_TYPE, &[oid("1.2.840.113549.1.7.1")]));
    assert_eq!(
        wrong_ct,
        Err(TsaError::SignedAttribute(
            "content-type is not id-ct-TSTInfo"
        ))
    );
    let twice = with_attrs(|_, a| a.push(attr(CONTENT_TYPE, &[oid(TST_INFO)])));
    assert_eq!(
        twice,
        Err(TsaError::SignedAttribute("an attribute type appears twice"))
    );
    let multi = with_attrs(|_, a| {
        a[0] = attr(CONTENT_TYPE, &[oid(TST_INFO), oid("1.2.840.113549.1.7.1")]);
    });
    assert_eq!(
        multi,
        Err(TsaError::SignedAttribute(
            "content-type must have one value"
        ))
    );
    let no_md = with_attrs(without(MESSAGE_DIGEST));
    assert_eq!(
        no_md,
        Err(TsaError::SignedAttribute("message-digest is missing"))
    );
    let empty = with_attrs(|_, a| a.clear());
    assert_eq!(empty, Err(TsaError::MissingSignedAttributes));
}

#[test]
fn unsorted_signed_attributes_are_not_der() {
    let mut s = p384();
    let mut attrs = standard_attrs(&s, &tst());
    attrs.sort();
    attrs.reverse();
    s.attrs = Some(attrs);
    s.unsorted_attrs = true;
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::NotCanonical("SignedData"))
    );
}

// --- TSTInfo (M4.6, m8) -----------------------------------------------------------------------

fn with_tst(t: &[u8]) -> Result<rpl_tsa::TimeAttestation, TsaError> {
    verify(&signed(&p384(), t))
}

fn extension(id: &str, critical: Option<bool>) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if let Some(c) = critical {
        parts.push(vec![0x01, 0x01, if c { 0xff } else { 0x00 }]);
    }
    parts.push(octets(&[0x05, 0x00]));
    seq(&parts)
}

#[test]
fn tst_info_errors() {
    assert!(with_tst(&tst_custom(1, SHA256, &[])).is_ok());
    assert_eq!(
        with_tst(&tst_custom(2, SHA256, &[])),
        Err(TsaError::TstInfoVersion)
    );
    assert_eq!(
        with_tst(&tst_custom(1, SHA384, &[])),
        Err(TsaError::ImprintAlgorithm(SHA384.into()))
    );
    let exts = |e: Vec<Vec<u8>>| ctx(1, &e.concat());
    assert_eq!(
        with_tst(&tst_custom(
            1,
            SHA256,
            &[exts(vec![extension("1.2.3.4.9", Some(true))])]
        )),
        Err(TsaError::CriticalExtension("1.2.3.4.9".into()))
    );
    // Non-critical extensions are fine, including an explicitly encoded FALSE (the tolerance).
    assert!(
        with_tst(&tst_custom(
            1,
            SHA256,
            &[exts(vec![extension("1.2.3.4.9", None)])]
        ))
        .is_ok()
    );
    assert!(
        with_tst(&tst_custom(
            1,
            SHA256,
            &[exts(vec![extension("1.2.3.4.9", Some(false))])]
        ))
        .is_ok()
    );
    // Extensions ::= SEQUENCE SIZE (1..MAX).
    assert!(matches!(
        with_tst(&tst_custom(1, SHA256, &[exts(vec![])])),
        Err(TsaError::Malformed {
            what: "TSTInfo",
            ..
        })
    ));
}

#[test]
fn accuracy_range() {
    let accuracy = |parts: Vec<Vec<u8>>| with_tst(&tst_custom(1, SHA256, &[seq(&parts)]));
    let millis = |v: &[u8]| tlv(0x80, v);
    let micros = |v: &[u8]| tlv(0x81, v);
    let a = accuracy(vec![uint(&[1]), millis(&[0x03, 0xe7]), micros(&[1])]).unwrap();
    let acc = a.accuracy.unwrap();
    assert_eq!((acc.seconds, acc.millis, acc.micros), (1, 999, 1));
    for bad in [
        vec![millis(&[0])],
        vec![millis(&[0x03, 0xe8])],
        vec![micros(&[0x03, 0xe8])],
    ] {
        assert!(matches!(
            accuracy(bad),
            Err(TsaError::Malformed {
                what: "TSTInfo accuracy",
                ..
            })
        ),);
    }
}

// --- CMS structure (M4.7) ---------------------------------------------------------------------

#[test]
fn signer_count_zero_and_too_many() {
    let tok = common::token(&tst(), &[], &[local("p384.cer")]);
    assert_eq!(verify(&tok), Err(TsaError::SignerCount(0)));
    let s = p384();
    let many: Vec<&Signer> = (0..=MAX_SIGNER_INFOS).map(|_| &s).collect();
    let tok = common::token(&tst(), &many, std::slice::from_ref(&s.cert));
    assert_eq!(verify(&tok), Err(TsaError::TooMany("SignedData")));
}

/// The p384 certificate with one byte of its signature changed: still canonical DER, same issuer
/// and serial, a different certificate.
fn p384_twin() -> Vec<u8> {
    let mut twin = local("p384.cer");
    let last = twin.len() - 1;
    twin[last] ^= 0x01;
    twin
}

#[test]
fn ambiguous_signer() {
    let s = p384();
    let tok = common::token(&tst(), &[&s], &[s.cert.clone(), p384_twin()]);
    assert_eq!(verify(&tok), Err(TsaError::AmbiguousSigner));
    // The same certificate twice is not ambiguous.
    let tok = common::token(&tst(), &[&s], &[s.cert.clone(), s.cert.clone()]);
    assert!(verify(&tok).is_ok());
}

/// m2: an unrelated certificate whose subject key identifier doesn't decode doesn't stop the
/// search by key identifier.
#[test]
fn malformed_ski_on_another_certificate() {
    let mut ca = local("ca.cer");
    // subjectKeyIdentifier: OID 2.5.29.14, then OCTET STRING { OCTET STRING (20) }.
    let at = ca
        .windows(7)
        .position(|w| w == [0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14])
        .unwrap();
    ca[at + 5] = 0x05; // the inner OCTET STRING becomes a 20-byte NULL: malformed
    let mut s = p384();
    s.by_ski = true;
    let tok = common::token(&tst(), &[&s], &[ca, s.cert.clone()]);
    assert_eq!(verify(&tok).unwrap().authority_name, "p384");
}

// --- Several pins per authority (M1) ----------------------------------------------------------

#[test]
fn one_authority_by_name_with_several_pins() {
    let rsa = local("rsa3072.cer");
    let p = local("p384.cer");
    let tokens = vec![
        common::local_token("rsa3072"),
        common::local_token("p384"),
        common::p384_token("20261210120000Z"),
    ];
    // Two entries under one name.
    let split = vec![("tsa", sha256(&rsa)), ("tsa", sha256(&p))];
    let (atts, errors) = attestations(&tokens, &imprint(), &split);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].authority_name, "tsa");
    assert_eq!(atts[0].authority_index, 0);
    // One entry with two pins: either certificate verifies, as the same authority.
    let multi = vec![("tsa", vec![sha256(&rsa), sha256(&p)])];
    let (atts, errors) = attestations(&tokens, &imprint(), &multi);
    assert_eq!(errors, []);
    assert_eq!(atts.len(), 1);
    let a = verify_token(&tokens[1], &imprint(), &multi, None).unwrap();
    assert_eq!(
        (a.authority_name.as_str(), a.cert_sha256),
        ("tsa", sha256(&p))
    );
}

#[test]
fn invalid_authority_lists() {
    let a = sha256(b"a");
    let b = sha256(b"b");
    assert!(validate_authorities(&[("x", a), ("y", b), ("x", b)]).is_err());
    assert_eq!(
        validate_authorities(&[("x", a), ("y", a)]),
        Err(TsaError::InvalidAuthorities("one pin under two names"))
    );
    assert_eq!(
        validate_authorities(&[("x", Vec::<[u8; 32]>::new())]),
        Err(TsaError::InvalidAuthorities("an authority has no pins"))
    );
    let five: Vec<[u8; 32]> = (0..=MAX_PINS_PER_AUTHORITY)
        .map(|i| sha256(&[u8::try_from(i).unwrap()]))
        .collect();
    assert_eq!(
        validate_authorities(&[("x", five.clone())]),
        Err(TsaError::InvalidAuthorities(
            "more than MAX_PINS_PER_AUTHORITY pins"
        ))
    );
    let (first, rest) = five.split_at(2);
    assert_eq!(
        validate_authorities(&[("x", first.to_vec()), ("x", rest.to_vec())]),
        Err(TsaError::InvalidAuthorities(
            "more than MAX_PINS_PER_AUTHORITY pins for one name"
        ))
    );
    // The same pin repeated under one name is harmless.
    assert!(validate_authorities(&[("x", a), ("x", a)]).is_ok());
    // Verification refuses an invalid list.
    let bad = vec![
        ("x", sha256(&local("p384.cer"))),
        ("y", sha256(&local("p384.cer"))),
    ];
    assert_eq!(
        verify_token(&common::local_token("p384"), &imprint(), &bad, None),
        Err(TsaError::InvalidAuthorities("one pin under two names"))
    );
    let (atts, errors) = attestations(&[common::local_token("p384")], &imprint(), &bad);
    assert_eq!(atts, []);
    assert_eq!(errors.len(), 1);
}

// --- Limits (M2) ------------------------------------------------------------------------------

#[test]
fn byte_limits() {
    let big = vec![0x30; MAX_TOKEN_LEN + 1];
    assert_eq!(
        verify(&big),
        Err(TsaError::TooLarge {
            what: "token",
            len: MAX_TOKEN_LEN + 1,
            max: MAX_TOKEN_LEN
        })
    );
    let big = vec![0x30; MAX_RESPONSE_LEN + 1];
    assert!(matches!(
        token_from_response(&big),
        Err(TsaError::TooLarge {
            what: "response",
            ..
        })
    ));
    let token = common::local_token("p384");
    let cert = local("p384.cer");
    let too_many: Vec<&[u8]> = (0..=MAX_EXTRA_CERTIFICATES)
        .map(|_| cert.as_slice())
        .collect();
    assert_eq!(
        verify_token_with_certificates(&token, &imprint(), &pins(), None, &too_many),
        Err(TsaError::TooMany("out-of-band certificates"))
    );
    let huge = vec![0x30; MAX_CERTIFICATE_LEN + 1];
    assert!(matches!(
        verify_token_with_certificates(&token, &imprint(), &pins(), None, &[&huge]),
        Err(TsaError::TooLarge {
            what: "out-of-band certificate",
            ..
        })
    ));
}

#[test]
fn count_limits() {
    let s = p384();
    let certs: Vec<Vec<u8>> = (0..=MAX_CERTIFICATES).map(|_| s.cert.clone()).collect();
    assert_eq!(
        verify(&common::token(&tst(), &[&s], &certs)),
        Err(TsaError::TooMany("SignedData"))
    );
    let mut s = p384();
    s.extra_attrs = (0..MAX_ATTRIBUTES)
        .map(|i| attr(&format!("1.2.3.4.{i}"), &[null()]))
        .collect();
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::TooMany("SignedData"))
    );
    // A token packed with SignerInfos is refused at the limit, decoding no more than it.
    let s = p384();
    let many: Vec<&Signer> = (0..100).map(|_| &s).collect();
    let tok = common::token(&tst(), &many, std::slice::from_ref(&s.cert));
    assert!(tok.len() <= MAX_TOKEN_LEN);
    assert_eq!(verify(&tok), Err(TsaError::TooMany("SignedData")));
    // attestations() verifies at most MAX_TOKENS tokens.
    let tokens = vec![b"x".to_vec(); MAX_TOKENS + 2];
    let (_, errors) = attestations(&tokens, &imprint(), &pins());
    assert_eq!(errors.len(), MAX_TOKENS + 2);
    assert_eq!(
        errors[MAX_TOKENS],
        (MAX_TOKENS, TsaError::TooMany("tokens"))
    );
    assert!(matches!(errors[0].1, TsaError::Malformed { .. }));
}

// --- Minors -----------------------------------------------------------------------------------

/// m3: a granted response whose token isn't a `ContentInfo`.
#[test]
fn response_token_must_be_a_sequence() {
    let resp = seq(&[seq(&[uint(&[0])]), null()]);
    assert!(matches!(
        token_from_response(&resp),
        Err(TsaError::Malformed {
            what: "TimeStampToken",
            ..
        })
    ));
    // m8: statusString ::= SEQUENCE SIZE (1..MAX).
    let resp = seq(&[seq(&[uint(&[2]), seq(&[])])]);
    assert!(matches!(
        token_from_response(&resp),
        Err(TsaError::Malformed {
            what: "PKIStatusInfo",
            ..
        })
    ));
}

/// m6: an empty expected nonce matches nothing, not even a token nonce of 0.
#[test]
fn empty_nonce_matches_nothing() {
    let tok = signed(
        &p384(),
        &tst_info(&imprint(), "20261210120000Z", Some(&[0])),
    );
    assert!(verify_token(&tok, &imprint(), &pins(), Some(&[0])).is_ok());
    assert_eq!(
        verify_token(&tok, &imprint(), &pins(), Some(&[])),
        Err(TsaError::NonceMismatch)
    );
}

// --- Neon's confirmation minors -----------------------------------------------------------------

/// Confirm minor 1: CMS versions above v5.
#[test]
fn cms_version_above_5() {
    let s = p384();
    let certs = Some(s.cert.clone());
    assert!(verify(&common::token_with(&tst(), &[&s], 5, certs.clone(), None)).is_ok());
    assert_eq!(
        verify(&common::token_with(&tst(), &[&s], 6, certs, None)),
        Err(TsaError::Malformed {
            what: "SignedData",
            detail: "CMSVersion above v5".into()
        })
    );
    let mut s = p384();
    s.version = Some(6);
    assert_eq!(
        verify(&signed(&s, &tst())),
        Err(TsaError::Malformed {
            what: "SignerInfo",
            detail: "CMSVersion above v5".into()
        })
    );
}

/// Confirm minor 2: `CertificateChoices` must be a SEQUENCE or a constructed `[0]`..`[3]`.
#[test]
fn certificate_choices_tags() {
    let s = p384();
    let with = |other: Vec<u8>| {
        verify(&common::token_with(
            &tst(),
            &[&s],
            3,
            Some([s.cert.clone(), other].concat()),
            None,
        ))
    };
    // An `other` certificate format ([3]) is skipped.
    assert!(with(ctx(3, &[oid("1.2.3.4.5"), null()].concat())).is_ok());
    for bad in [null(), uint(&[1]), tlv(0x83, b"x"), ctx(4, &null())] {
        assert!(matches!(
            with(bad),
            Err(TsaError::Malformed {
                what: "CertificateChoices",
                ..
            })
        ),);
    }
}

/// Confirm minor 3: an empty authority name.
#[test]
fn empty_authority_name() {
    assert_eq!(
        validate_authorities(&[("", sha256(b"a"))]),
        Err(TsaError::InvalidAuthorities(
            "an authority has an empty name"
        ))
    );
}

/// Confirm minor 4: `SIZE (1..MAX)` on the SETs the verifier otherwise ignores.
#[test]
fn empty_ignored_sets() {
    let s = p384();
    let empty = |what: &'static str, detail: &str| {
        Err(TsaError::Malformed {
            what,
            detail: detail.into(),
        })
    };
    assert_eq!(
        verify(&common::token_with(&tst(), &[&s], 3, Some(vec![]), None)),
        empty("SignedData", "certificates is an empty SET")
    );
    assert_eq!(
        verify(&common::token_with(
            &tst(),
            &[&s],
            3,
            Some(s.cert.clone()),
            Some(vec![])
        )),
        empty("SignedData", "crls is an empty SET")
    );
    let mut u = p384();
    u.unsigned_attrs = Some(vec![]);
    assert_eq!(
        verify(&signed(&u, &tst())),
        empty("SignerInfo", "unsignedAttrs is an empty SET")
    );
    let mut u = p384();
    u.unsigned_attrs = Some(vec![attr("1.2.3.4.6", &[])]);
    assert_eq!(
        verify(&signed(&u, &tst())),
        empty("Attribute", "attrValues is an empty SET")
    );
    let mut a = p384();
    a.extra_attrs.push(attr("1.2.3.4.6", &[]));
    assert_eq!(
        verify(&signed(&a, &tst())),
        empty("Attribute", "attrValues is an empty SET")
    );
    // A non-empty unsigned attribute is fine.
    let mut u = p384();
    u.unsigned_attrs = Some(vec![attr("1.2.3.4.6", &[null()])]);
    assert!(verify(&signed(&u, &tst())).is_ok());
}

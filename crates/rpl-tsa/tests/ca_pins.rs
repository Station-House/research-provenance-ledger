//! Issuing-CA pins (`PinKind::IssuingCa`) against the TEST-ONLY chain fixtures in
//! `tests/fixtures/chain`: valid RSA-3072 and P-384 chains, every leaf and issuer rejection, a
//! two-level chain, and the CVE-2026-39984 shape (a certificate in the token that isn't the
//! signer's satisfies every constraint the signer's doesn't).

mod common;

use common::{Key, Signer, chain_cert, imprint, sha256, token, tst_info};
use rpl_tsa::{
    Disallowed, HashAlgorithm, IssuerError, PinKind, SignatureAlgorithm, TimeAttestation, TsaError,
    attestations_with_pin_kind, verify_token, verify_token_with_pin_kind,
};

/// `genTime` of every token here, inside every fixture's validity but the expired ones'.
const GEN_TIME: &str = "20261210120000Z";
const GEN_TIME_MS: u64 = 1_796_904_000_000;

fn ca_pin(name: &str) -> [u8; 32] {
    sha256(&chain_cert(name))
}

/// One authority, `tsa`, pinned by the named CA certificates.
fn pinned(cas: &[&str]) -> Vec<(String, Vec<[u8; 32]>)> {
    vec![("tsa".to_owned(), cas.iter().map(|c| ca_pin(c)).collect())]
}

/// A token signed by `key` as the certificate `cert` (DER), carrying the certificates `bag`
/// (DER, in that order).
fn token_as(key: Key, cert: Vec<u8>, bag: &[Vec<u8>]) -> Vec<u8> {
    let signer = Signer::with_cert(key, cert);
    token(&tst_info(&imprint(), GEN_TIME, None), &[&signer], bag)
}

/// A token by the shared P-384 leaf key as the chain certificate `leaf`, carrying `leaf` and the
/// chain certificates `others`.
fn p384_token(leaf: &str, others: &[&str]) -> Vec<u8> {
    let mut bag = vec![chain_cert(leaf)];
    bag.extend(others.iter().map(|n| chain_cert(n)));
    token_as(Key::chain_p384("leaf-p384"), chain_cert(leaf), &bag)
}

fn verify<A: rpl_tsa::PinnedAuthority>(
    token: &[u8],
    authorities: &[A],
) -> Result<TimeAttestation, TsaError> {
    verify_token_with_pin_kind(
        token,
        &imprint(),
        authorities,
        PinKind::IssuingCa,
        None,
        &[],
    )
}

fn issuer_error(ca: &str, error: IssuerError) -> Result<TimeAttestation, TsaError> {
    Err(TsaError::Issuer {
        cert_sha256: ca_pin(ca),
        error,
    })
}

// --- Valid chains ---------------------------------------------------------------------------

#[test]
fn p384_leaf_under_a_pinned_p384_ca() {
    let a = verify(
        &p384_token("leaf-p384", &["ca-p384"]),
        &pinned(&["ca-p384"]),
    )
    .unwrap();
    assert_eq!(a.authority_name, "tsa");
    assert_eq!(a.authority_index, 0);
    assert_eq!(a.cert_sha256, sha256(&chain_cert("leaf-p384")));
    assert_eq!(
        a.signature_algorithm,
        SignatureAlgorithm::EcdsaP384 {
            hash: HashAlgorithm::Sha384
        }
    );
    assert_eq!(a.gen_time_ms, GEN_TIME_MS);
    // In any order, with the root and unrelated certificates alongside.
    for bag in [
        &["ca-p384", "root"][..],
        &["root", "ca-other", "ca-p384"][..],
        &["leaf-rsa3072", "ca-p384", "ca-rsa3072"][..],
    ] {
        assert_eq!(
            verify(&p384_token("leaf-p384", bag), &pinned(&["ca-p384"])).as_ref(),
            Ok(&a),
            "{bag:?}"
        );
    }
    // A leaf without basicConstraints is an end-entity certificate too.
    assert!(
        verify(
            &p384_token("leaf-no-bc", &["ca-p384"]),
            &pinned(&["ca-p384"])
        )
        .is_ok()
    );
}

#[test]
fn rsa3072_leaf_under_a_pinned_rsa3072_ca() {
    let leaf = chain_cert("leaf-rsa3072");
    let bag = [leaf.clone(), chain_cert("ca-rsa3072")];
    for pss in [false, true] {
        let t = token_as(Key::chain_rsa("leaf-rsa3072", pss), leaf.clone(), &bag);
        let a = verify(&t, &pinned(&["ca-rsa3072"])).unwrap();
        assert_eq!(a.cert_sha256, sha256(&leaf));
        assert!(matches!(
            a.signature_algorithm,
            SignatureAlgorithm::RsaPkcs1v15 {
                modulus_bits: 3072,
                ..
            } | SignatureAlgorithm::RsaPss {
                modulus_bits: 3072,
                ..
            }
        ));
    }
    // A P-384 leaf the RSA-3072 CA signed with sha512WithRSAEncryption.
    assert!(
        verify(
            &p384_token("leaf-sha512", &["ca-rsa3072"]),
            &pinned(&["ca-rsa3072"])
        )
        .is_ok()
    );
}

#[test]
fn an_authority_with_two_ca_pins_counts_once() {
    let authorities = pinned(&["ca-p384", "ca-rsa3072"]);
    let rsa_leaf = chain_cert("leaf-rsa3072");
    let tokens = [
        p384_token("leaf-p384", &["ca-p384"]),
        token_as(
            Key::chain_rsa("leaf-rsa3072", false),
            rsa_leaf.clone(),
            &[rsa_leaf, chain_cert("ca-rsa3072")],
        ),
    ];
    for t in &tokens {
        assert_eq!(verify(t, &authorities).unwrap().authority_name, "tsa");
    }
    let (atts, errors) =
        attestations_with_pin_kind(&tokens, &imprint(), &authorities, PinKind::IssuingCa);
    assert_eq!(atts.len(), 1);
    assert_eq!(errors, vec![]);
}

// --- The signer's certificate: every leaf constraint -----------------------------------------

#[test]
fn leaf_profile_rejections() {
    let pins = pinned(&["ca-p384"]);
    let cases: [(&str, TsaError); 5] = [
        ("leaf-no-eku", TsaError::ExtendedKeyUsage("missing")),
        (
            "leaf-eku-noncritical",
            TsaError::ExtendedKeyUsage("not marked critical"),
        ),
        (
            "leaf-eku-extra",
            TsaError::ExtendedKeyUsage("must be exactly id-kp-timeStamping"),
        ),
        ("leaf-ca", TsaError::SignerBasicConstraints("has cA true")),
        (
            "leaf-expired",
            TsaError::OutsideValidity {
                gen_time_ms: GEN_TIME_MS,
                not_before_ms: 1_577_836_800_000,
                not_after_ms: 1_609_459_200_000,
            },
        ),
    ];
    for (leaf, expected) in cases {
        assert_eq!(
            verify(&p384_token(leaf, &["ca-p384"]), &pins),
            Err(expected),
            "{leaf}"
        );
    }
    // A weak leaf key (RSA-2048).
    let weak = chain_cert("leaf-rsa2048");
    let t = token_as(
        Key::chain_rsa("leaf-rsa2048", false),
        weak.clone(),
        &[weak, chain_cert("ca-p384")],
    );
    assert_eq!(
        verify(&t, &pins),
        Err(TsaError::Disallowed(Disallowed::RsaModulusTooSmall {
            bits: 2048
        }))
    );
}

#[test]
fn a_ca_leaf_is_refused_under_leaf_pins_too() {
    // The leaf profile is the same whatever the pin kind: a CA certificate can't sign tokens.
    let t = p384_token("leaf-ca", &["ca-p384"]);
    let pins = [("tsa", sha256(&chain_cert("leaf-ca")))];
    assert_eq!(
        verify_token(&t, &imprint(), &pins, None),
        Err(TsaError::SignerBasicConstraints("has cA true"))
    );
}

// --- The issuer: every issuer constraint ----------------------------------------------------

#[test]
fn issuer_rejections() {
    // ecdsa-with-SHA256 isn't on the certificate-signature allowlist.
    assert_eq!(
        verify(
            &p384_token("leaf-ecdsa-sha256", &["ca-p384"]),
            &pinned(&["ca-p384"])
        ),
        issuer_error(
            "ca-p384",
            IssuerError::SignatureAlgorithm("1.2.840.10045.4.3.2".into())
        )
    );
    // Issued by an unpinned CA: the pinned CA, present, isn't its issuer; absent, nothing is.
    assert_eq!(
        verify(
            &p384_token("leaf-other", &["ca-other", "ca-p384"]),
            &pinned(&["ca-p384"])
        ),
        issuer_error("ca-p384", IssuerError::SubjectMismatch)
    );
    assert_eq!(
        verify(
            &p384_token("leaf-other", &["ca-other"]),
            &pinned(&["ca-p384"])
        ),
        Err(TsaError::NoPinnedIssuer)
    );
    // Issued by the pinned CA's sibling: same subject name, another key.
    assert_eq!(
        verify(
            &p384_token("leaf-sibling", &["ca-p384", "ca-sibling"]),
            &pinned(&["ca-p384"])
        ),
        issuer_error("ca-p384", IssuerError::BadSignature)
    );
    // The pinned CA has expired by genTime.
    assert_eq!(
        verify(
            &p384_token("leaf-under-expired-ca", &["ca-expired"]),
            &pinned(&["ca-expired"])
        ),
        issuer_error(
            "ca-expired",
            IssuerError::OutsideValidity {
                gen_time_ms: GEN_TIME_MS,
                not_before_ms: 1_577_836_800_000,
                not_after_ms: 1_609_459_200_000,
            }
        )
    );
    // A weak CA key.
    assert_eq!(
        verify(
            &p384_token("leaf-under-weak-ca", &["ca-rsa2048"]),
            &pinned(&["ca-rsa2048"])
        ),
        issuer_error(
            "ca-rsa2048",
            IssuerError::Key(Disallowed::RsaModulusTooSmall { bits: 2048 })
        )
    );
    // Pinned certificates that aren't CAs.
    for (leaf, ca, error) in [
        (
            "leaf-under-not-ca",
            "not-ca",
            IssuerError::NotCa("has cA false"),
        ),
        ("leaf-under-no-bc", "ca-no-bc", IssuerError::NotCa("absent")),
        (
            "leaf-under-no-certsign",
            "ca-no-certsign",
            IssuerError::KeyUsage,
        ),
    ] {
        assert_eq!(
            verify(&p384_token(leaf, &[ca]), &pinned(&[ca])),
            issuer_error(ca, error),
            "{leaf}"
        );
    }
}

#[test]
fn a_leaf_signature_that_does_not_verify() {
    // leaf-p384 with one bit of its signature flipped: still canonical DER, still the one the
    // SignerIdentifier names, but the pinned CA's key doesn't verify it.
    let mut leaf = chain_cert("leaf-p384");
    let last = leaf.len() - 1;
    leaf[last] ^= 0x01;
    let t = token_as(
        Key::chain_p384("leaf-p384"),
        leaf.clone(),
        &[leaf, chain_cert("ca-p384")],
    );
    assert_eq!(
        verify(&t, &pinned(&["ca-p384"])),
        issuer_error("ca-p384", IssuerError::BadSignature)
    );
}

#[test]
fn a_two_level_chain_is_refused() {
    // root -> ca-p384 -> subca -> leaf: the leaf must be issued directly by a pinned CA.
    let t = p384_token("leaf-two-level", &["subca", "ca-p384", "root"]);
    for ca in ["ca-p384", "root"] {
        assert_eq!(
            verify(&t, &pinned(&[ca])),
            issuer_error(ca, IssuerError::SubjectMismatch),
            "{ca}"
        );
    }
    // Pinning the sub-CA itself makes it the direct issuer.
    assert!(verify(&t, &pinned(&["subca"])).is_ok());
}

#[test]
fn the_issuer_must_be_in_the_token() {
    // Out-of-band certificates are searched for the signer only.
    let leaf = chain_cert("leaf-p384");
    let t = token_as(
        Key::chain_p384("leaf-p384"),
        leaf.clone(),
        std::slice::from_ref(&leaf),
    );
    let ca = chain_cert("ca-p384");
    assert_eq!(
        verify_token_with_pin_kind(
            &t,
            &imprint(),
            &pinned(&["ca-p384"]),
            PinKind::IssuingCa,
            None,
            &[&ca]
        ),
        Err(TsaError::NoPinnedIssuer)
    );
}

#[test]
fn a_leaf_pin_in_a_ca_list_fails_closed() {
    // A format-2 (signing-certificate) pin read as an issuing-CA pin: the leaf isn't its own
    // issuer, so the token counts for nothing.
    let leaf = chain_cert("leaf-p384");
    let pins = [("tsa", sha256(&leaf))];
    assert_eq!(
        verify(&p384_token("leaf-p384", &["ca-p384"]), &pins),
        Err(TsaError::Issuer {
            cert_sha256: sha256(&leaf),
            error: IssuerError::SubjectMismatch
        })
    );
}

// --- CVE-2026-39984: constraints on the signer, never on another certificate ---------------

#[test]
fn another_certificate_in_the_token_never_stands_in_for_the_signer() {
    // In each case the token also carries leaf-p384, which satisfies every leaf constraint and
    // was issued by the pinned CA, but the certificate the SignerIdentifier names doesn't.
    let pins = pinned(&["ca-p384"]);
    let decoy = ["leaf-p384", "ca-p384"];
    assert_eq!(
        verify(&p384_token("leaf-no-eku", &decoy), &pins),
        Err(TsaError::ExtendedKeyUsage("missing"))
    );
    assert_eq!(
        verify(&p384_token("leaf-eku-extra", &decoy), &pins),
        Err(TsaError::ExtendedKeyUsage(
            "must be exactly id-kp-timeStamping"
        ))
    );
    assert_eq!(
        verify(&p384_token("leaf-ca", &decoy), &pins),
        Err(TsaError::SignerBasicConstraints("has cA true"))
    );
    assert!(matches!(
        verify(&p384_token("leaf-expired", &decoy), &pins),
        Err(TsaError::OutsideValidity { .. })
    ));
    // The signer was issued by an unpinned CA; the decoy by the pinned one.
    assert_eq!(
        verify(
            &p384_token("leaf-other", &["leaf-p384", "ca-p384", "ca-other"]),
            &pins
        ),
        issuer_error("ca-p384", IssuerError::SubjectMismatch)
    );
    // The decoy listed first, before the signer.
    let signer = chain_cert("leaf-no-eku");
    let t = token_as(
        Key::chain_p384("leaf-p384"),
        signer.clone(),
        &[chain_cert("leaf-p384"), chain_cert("ca-p384"), signer],
    );
    assert_eq!(
        verify(&t, &pins),
        Err(TsaError::ExtendedKeyUsage("missing"))
    );
}

// --- Counting: at most one authority per token ----------------------------------------------

#[test]
fn a_token_matching_two_authorities_counts_for_neither() {
    // ca-p384-reissued has ca-p384's subject and key: both validly issued leaf-p384.
    let t = p384_token("leaf-p384", &["ca-p384", "ca-p384-reissued"]);
    let two = vec![
        ("tsa-a".to_owned(), vec![ca_pin("ca-p384")]),
        ("tsa-b".to_owned(), vec![ca_pin("ca-p384-reissued")]),
    ];
    assert_eq!(verify(&t, &two), Err(TsaError::AmbiguousAuthority));
    let (atts, errors) = attestations_with_pin_kind(
        std::slice::from_ref(&t),
        &imprint(),
        &two,
        PinKind::IssuingCa,
    );
    assert_eq!(atts, vec![]);
    assert_eq!(errors, [(0, TsaError::AmbiguousAuthority)]);
    // Both pinned by one authority, the token counts for it.
    assert_eq!(
        verify(&t, &pinned(&["ca-p384", "ca-p384-reissued"]))
            .unwrap()
            .authority_name,
        "tsa"
    );
    // Only one of them pinned: the other is just another certificate in the token.
    assert_eq!(verify(&t, &two[..1]).unwrap().authority_name, "tsa-a");
    // One pin under two names is refused outright, whatever the kind.
    let repeated = vec![
        ("tsa-a".to_owned(), vec![ca_pin("ca-p384")]),
        ("tsa-b".to_owned(), vec![ca_pin("ca-p384")]),
    ];
    assert_eq!(
        verify(&t, &repeated),
        Err(TsaError::InvalidAuthorities("one pin under two names"))
    );
}

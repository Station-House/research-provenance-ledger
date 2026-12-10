//! Shared test helpers: fixtures, a minimal DER writer, and a token builder for the cases OpenSSL
//! won't produce (bad extended key usage, missing or wrong signed attributes, two signers, PSS,
//! chosen `genTime` values).
//!
//! The builder writes DER by hand, independently of the crate's decoders, and signs with the
//! TEST-ONLY keys in `tests/fixtures/local`.

#![allow(dead_code)]

use std::path::PathBuf;

use der::Encode;
use der::asn1::ObjectIdentifier;
use p384::ecdsa::signature::hazmat::PrehashSigner;
use p384::pkcs8::DecodePrivateKey as _;
use rand::SeedableRng;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The public test checkpoint every fixture attests: `example.org/rpl-test`, size 1, zero root.
pub const ORIGIN: &str = "example.org/rpl-test";

pub fn imprint() -> [u8; 32] {
    rpl_tsa::checkpoint_imprint(ORIGIN, 1, &[0; 32])
}

pub fn fixture(path: &str) -> Vec<u8> {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", path]
        .iter()
        .collect();
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

pub fn local(name: &str) -> Vec<u8> {
    fixture(&format!("local/{name}"))
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// A file in `tests/fixtures/chain` (the TEST-ONLY issuing-CA fixtures).
pub fn chain(name: &str) -> Vec<u8> {
    fixture(&format!("chain/{name}"))
}

/// A certificate in `tests/fixtures/chain`, by name without `.cer`.
pub fn chain_cert(name: &str) -> Vec<u8> {
    chain(&format!("{name}.cer"))
}

/// The pin of a local certificate.
pub fn pin(name: &str) -> (String, [u8; 32]) {
    (name.to_owned(), sha256(&local(&format!("{name}.cer"))))
}

/// The token inside a local response.
pub fn local_token(name: &str) -> Vec<u8> {
    rpl_tsa::token_from_response(&local(&format!("{name}.tsr"))).expect("granted")
}

// --- DER writer ---------------------------------------------------------------------------

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A DER SET OF: elements sorted by their encodings.
pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v = parts.to_vec();
    v.sort();
    tlv(0x31, &v.concat())
}

pub fn oid(s: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(s).to_der().unwrap()
}

pub fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

/// A non-negative INTEGER from big-endian bytes.
pub fn uint(b: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = b.iter().copied().skip_while(|&x| x == 0).collect();
    if v.is_empty() || v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

/// `[n]` constructed (EXPLICIT, or IMPLICIT over a constructed type).
pub fn ctx(n: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xa0 | n, content)
}

pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const SHA1: &str = "1.3.14.3.2.26";
pub const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
pub const SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
pub const ALG_PROTECTION: &str = "1.2.840.113549.1.9.52";

// --- TSTInfo ------------------------------------------------------------------------------

/// A `TSTInfo` with policy 1.2.3.4.1, a SHA-256 imprint, serial 42 and the given `genTime`.
pub fn tst_info(imprint: &[u8; 32], gen_time: &str, nonce: Option<&[u8]>) -> Vec<u8> {
    let mut parts = vec![
        uint(&[1]),
        oid("1.2.3.4.1"),
        seq(&[seq(&[oid(SHA256), null()]), octets(imprint)]),
        uint(&[42]),
        tlv(0x18, gen_time.as_bytes()),
    ];
    if let Some(n) = nonce {
        parts.push(uint(n));
    }
    seq(&parts)
}

/// A `TSTInfo` with the given version and imprint algorithm, `genTime` 20261210120000Z, and
/// `extra` fields (accuracy, ordering, nonce, tsa, extensions, in that order) after it.
pub fn tst_custom(version: u8, imprint_alg: &str, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = vec![
        uint(&[version]),
        oid("1.2.3.4.1"),
        seq(&[seq(&[oid(imprint_alg), null()]), octets(&imprint())]),
        uint(&[42]),
        tlv(0x18, b"20261210120000Z"),
    ];
    parts.extend_from_slice(extra);
    seq(&parts)
}

/// An `Attribute` with the given values.
pub fn attr(type_oid: &str, values: &[Vec<u8>]) -> Vec<u8> {
    seq(&[oid(type_oid), set(values)])
}

// --- Token builder ------------------------------------------------------------------------

pub enum Key {
    P384(p384::ecdsa::SigningKey),
    /// P-384 signing with SHA-512 (`ecdsa-with-SHA512`, SHA-512 digest).
    P384Sha512(p384::ecdsa::SigningKey),
    RsaPkcs1(rsa::PrivateKey),
    RsaPss(rsa::PrivateKey),
}

impl Key {
    pub fn p384(name: &str) -> Self {
        Self::P384(p384::ecdsa::SigningKey::from_pkcs8_der(&local(&format!("{name}.pk8"))).unwrap())
    }

    /// A key from `tests/fixtures/chain` (`leaf-p384`).
    pub fn chain_p384(name: &str) -> Self {
        Self::P384(p384::ecdsa::SigningKey::from_pkcs8_der(&chain(&format!("{name}.pk8"))).unwrap())
    }

    /// An RSA key from `tests/fixtures/chain` (`leaf-rsa3072`, `leaf-rsa2048`).
    pub fn chain_rsa(name: &str, pss: bool) -> Self {
        let k = <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_der(&chain(
            &format!("{name}.pk8"),
        ))
        .unwrap();
        if pss {
            Self::RsaPss(k)
        } else {
            Self::RsaPkcs1(k)
        }
    }

    pub fn rsa(name: &str, pss: bool) -> Self {
        let k = <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_der(&local(
            &format!("{name}.pk8"),
        ))
        .unwrap();
        if pss {
            Self::RsaPss(k)
        } else {
            Self::RsaPkcs1(k)
        }
    }

    /// (digestAlgorithm, signatureAlgorithm) encodings.
    fn algorithms(&self) -> (Vec<u8>, Vec<u8>) {
        match self {
            Self::P384(_) => (seq(&[oid(SHA384)]), seq(&[oid("1.2.840.10045.4.3.3")])),
            Self::P384Sha512(_) => (seq(&[oid(SHA512)]), seq(&[oid("1.2.840.10045.4.3.4")])),
            Self::RsaPkcs1(_) => (
                seq(&[oid(SHA256)]),
                seq(&[oid("1.2.840.113549.1.1.11"), null()]),
            ),
            Self::RsaPss(_) => {
                let sha256 = seq(&[oid(SHA256)]);
                let params = seq(&[
                    ctx(0, &sha256),
                    ctx(1, &seq(&[oid("1.2.840.113549.1.1.8"), sha256.clone()])),
                    ctx(2, &uint(&[32])),
                ]);
                (sha256.clone(), seq(&[oid("1.2.840.113549.1.1.10"), params]))
            }
        }
    }

    fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::P384(_) => Sha384::digest(data).to_vec(),
            Self::P384Sha512(_) => Sha512::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        match self {
            Self::P384(k) => {
                let sig: p384::ecdsa::Signature = k.sign_prehash(&Sha384::digest(message)).unwrap();
                let (r, s) = sig.split_bytes();
                seq(&[uint(&r), uint(&s)])
            }
            Self::P384Sha512(k) => {
                let sig: p384::ecdsa::Signature = k.sign_prehash(&Sha512::digest(message)).unwrap();
                let (r, s) = sig.split_bytes();
                seq(&[uint(&r), uint(&s)])
            }
            Self::RsaPkcs1(k) => k
                .sign_with_rng(
                    &mut rng,
                    rsa::Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(message),
                )
                .unwrap(),
            Self::RsaPss(k) => k
                .sign_with_rng(
                    &mut rng,
                    rsa::Pss::<Sha256>::new_with_salt(32),
                    &Sha256::digest(message),
                )
                .unwrap(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum SigningCert {
    /// `signingCertificateV2` over the signer's certificate.
    V2,
    /// `signingCertificate` (SHA-1) over the signer's certificate.
    V1,
    /// `signingCertificateV2` over a different certificate.
    Wrong,
    /// `signingCertificateV2` with its DEFAULT SHA-256 encoded explicitly (not DER).
    V2ExplicitSha256,
    /// Neither attribute.
    Absent,
    /// `signingCertificateV2` with one `ESSCertIDv2` built from these parts: an optional
    /// `hashAlgorithm` encoding, the hash, and an optional `issuerSerial` encoding.
    V2With {
        hash_alg: Option<Vec<u8>>,
        hash: Vec<u8>,
        issuer_serial: Option<Vec<u8>>,
    },
}

pub struct Signer {
    pub key: Key,
    pub cert: Vec<u8>,
    /// Whether the `SignerInfo` carries signed attributes at all.
    pub signed_attrs: bool,
    pub signing_cert: SigningCert,
    /// Identify the signer by subject key identifier instead of issuer and serial.
    pub by_ski: bool,
    /// Replaces the key's `digestAlgorithm` encoding.
    pub digest_alg: Option<Vec<u8>>,
    /// Replaces the key's `signatureAlgorithm` encoding.
    pub sig_alg: Option<Vec<u8>>,
    /// Attributes added to the standard ones.
    pub extra_attrs: Vec<Vec<u8>>,
    /// Replaces the whole attribute list (the standard ones come from [`standard_attrs`]).
    pub attrs: Option<Vec<Vec<u8>>>,
    /// Keep the attributes in the given order instead of sorting the SET OF.
    pub unsorted_attrs: bool,
    /// Unsigned attributes (`[1] IMPLICIT`), if any; `Some(vec![])` encodes an empty SET.
    pub unsigned_attrs: Option<Vec<Vec<u8>>>,
    /// Replaces the `SignerInfo` version.
    pub version: Option<u8>,
}

impl Signer {
    pub fn new(key: Key, cert_name: &str) -> Self {
        Self {
            key,
            cert: local(&format!("{cert_name}.cer")),
            signed_attrs: true,
            signing_cert: SigningCert::V2,
            by_ski: false,
            digest_alg: None,
            sig_alg: None,
            extra_attrs: Vec::new(),
            attrs: None,
            unsorted_attrs: false,
            unsigned_attrs: None,
            version: None,
        }
    }
}

impl Signer {
    /// A signer whose certificate is `cert` (DER), with the defaults of [`Signer::new`].
    pub fn with_cert(key: Key, cert: Vec<u8>) -> Self {
        Self {
            cert,
            ..Self::new(key, "p384")
        }
    }
}

/// The `TBSCertificate` fields we need: issuer (DER), serial (DER INTEGER), SKI value.
pub fn cert_ids(cert: &[u8]) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
    use der::Decode;
    let c = x509_cert::Certificate::from_der(cert).unwrap();
    let tbs = c.tbs_certificate();
    let ski = tbs
        .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
        .unwrap()
        .map(|(_, s)| s.0.as_bytes().to_vec());
    (
        tbs.issuer().to_der().unwrap(),
        tbs.serial_number().to_der().unwrap(),
        ski,
    )
}

/// The standard signed attributes: content-type, message-digest, and the signing-certificate
/// attribute `signer.signing_cert` asks for.
pub fn standard_attrs(signer: &Signer, tst: &[u8]) -> Vec<Vec<u8>> {
    let (issuer, serial, _) = cert_ids(&signer.cert);
    let mut attrs = vec![
        attr(CONTENT_TYPE, &[oid(TST_INFO)]),
        attr(MESSAGE_DIGEST, &[octets(&signer.key.digest(tst))]),
    ];
    let issuer_serial = seq(&[seq(&[ctx(4, &issuer)]), serial]);
    let v2 = |cert_id: Vec<u8>| attr(SIGNING_CERT_V2, &[seq(&[seq(&[cert_id])])]);
    match &signer.signing_cert {
        SigningCert::V2 => attrs.push(v2(seq(&[octets(&sha256(&signer.cert)), issuer_serial]))),
        SigningCert::V1 => attrs.push(attr(
            "1.2.840.113549.1.9.16.2.12",
            &[seq(&[seq(&[seq(&[
                octets(&Sha1::digest(&signer.cert)),
                issuer_serial,
            ])])])],
        )),
        SigningCert::Wrong => attrs.push(v2(seq(&[octets(&sha256(&local("ca.cer")))]))),
        SigningCert::V2ExplicitSha256 => attrs.push(v2(seq(&[
            seq(&[oid(SHA256)]),
            octets(&sha256(&signer.cert)),
        ]))),
        SigningCert::Absent => {}
        SigningCert::V2With {
            hash_alg,
            hash,
            issuer_serial,
        } => {
            let mut parts = Vec::new();
            parts.extend(hash_alg.clone());
            parts.push(octets(hash));
            parts.extend(issuer_serial.clone());
            attrs.push(v2(seq(&parts)));
        }
    }
    attrs
}

fn signer_info(signer: &Signer, tst: &[u8]) -> Vec<u8> {
    let (issuer, serial, ski) = cert_ids(&signer.cert);
    let (sid, version) = if signer.by_ski {
        (tlv(0x80, &ski.expect("certificate has a SKI")), 3)
    } else {
        (seq(&[issuer.clone(), serial.clone()]), 1)
    };
    let (digest_alg, sig_alg) = signer.key.algorithms();
    let digest_alg = signer.digest_alg.clone().unwrap_or(digest_alg);
    let sig_alg = signer.sig_alg.clone().unwrap_or(sig_alg);
    let version = signer.version.unwrap_or(version);
    let mut parts = vec![uint(&[version]), sid, digest_alg];
    let to_sign = if signer.signed_attrs {
        let mut attrs = signer
            .attrs
            .clone()
            .unwrap_or_else(|| standard_attrs(signer, tst));
        attrs.extend(signer.extra_attrs.iter().cloned());
        let attrs = if signer.unsorted_attrs {
            tlv(0x31, &attrs.concat())
        } else {
            set(&attrs)
        };
        // [0] IMPLICIT in the SignerInfo; the signature covers the SET OF encoding.
        let mut implicit = attrs.clone();
        implicit[0] = 0xa0;
        parts.push(implicit);
        attrs
    } else {
        tst.to_vec()
    };
    parts.push(sig_alg);
    parts.push(octets(&signer.key.sign(&to_sign)));
    if let Some(unsigned) = &signer.unsigned_attrs {
        let mut sorted = unsigned.clone();
        sorted.sort();
        parts.push(ctx(1, &sorted.concat()));
    }
    seq(&parts)
}

/// A token (`ContentInfo`) over `tst` signed by every signer, carrying `certs`.
pub fn token(tst: &[u8], signers: &[&Signer], certs: &[Vec<u8>]) -> Vec<u8> {
    let certs = (!certs.is_empty()).then(|| certs.concat());
    token_with(tst, signers, 3, certs, None)
}

/// A token with the given `SignedData` version and raw `certificates` and `crls` contents
/// (`Some(vec![])` encodes an empty SET).
pub fn token_with(
    tst: &[u8],
    signers: &[&Signer],
    version: u8,
    certs: Option<Vec<u8>>,
    crls: Option<Vec<u8>>,
) -> Vec<u8> {
    let infos: Vec<Vec<u8>> = signers.iter().map(|s| signer_info(s, tst)).collect();
    let mut digest_algs: Vec<Vec<u8>> = signers
        .iter()
        .map(|s| s.digest_alg.clone().unwrap_or_else(|| s.key.algorithms().0))
        .collect();
    digest_algs.sort();
    digest_algs.dedup();
    let mut sd = vec![
        uint(&[version]),
        set(&digest_algs),
        seq(&[oid("1.2.840.113549.1.9.16.1.4"), ctx(0, &octets(tst))]),
    ];
    if let Some(certs) = certs {
        sd.push(ctx(0, &certs));
    }
    if let Some(crls) = crls {
        sd.push(ctx(1, &crls));
    }
    sd.push(set(&infos));
    seq(&[oid("1.2.840.113549.1.7.2"), ctx(0, &seq(&sd))])
}

/// A token signed by `signer` over `tst`, carrying the signer's certificate.
pub fn signed(signer: &Signer, tst: &[u8]) -> Vec<u8> {
    token(tst, &[signer], std::slice::from_ref(&signer.cert))
}

/// A P-384 token from the `p384` fixture key over a `TSTInfo` with the given `genTime`.
pub fn p384_token(gen_time: &str) -> Vec<u8> {
    let signer = Signer::new(Key::p384("p384"), "p384");
    let cert = signer.cert.clone();
    token(&tst_info(&imprint(), gen_time, None), &[&signer], &[cert])
}

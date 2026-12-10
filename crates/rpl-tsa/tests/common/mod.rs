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
use sha2::{Digest, Sha256, Sha384};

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

// --- Token builder ------------------------------------------------------------------------

pub enum Key {
    P384(p384::ecdsa::SigningKey),
    RsaPkcs1(rsa::PrivateKey),
    RsaPss(rsa::PrivateKey),
}

impl Key {
    pub fn p384(name: &str) -> Self {
        Self::P384(p384::ecdsa::SigningKey::from_pkcs8_der(&local(&format!("{name}.pk8"))).unwrap())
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

#[derive(Clone, Copy, PartialEq, Eq)]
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
}

pub struct Signer {
    pub key: Key,
    pub cert: Vec<u8>,
    /// Whether the `SignerInfo` carries signed attributes at all.
    pub signed_attrs: bool,
    pub signing_cert: SigningCert,
    /// Identify the signer by subject key identifier instead of issuer and serial.
    pub by_ski: bool,
}

impl Signer {
    pub fn new(key: Key, cert_name: &str) -> Self {
        Self {
            key,
            cert: local(&format!("{cert_name}.cer")),
            signed_attrs: true,
            signing_cert: SigningCert::V2,
            by_ski: false,
        }
    }
}

/// The `TBSCertificate` fields we need: issuer (DER), serial (DER INTEGER), SKI value.
fn cert_ids(cert: &[u8]) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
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

fn signer_info(signer: &Signer, tst: &[u8]) -> Vec<u8> {
    let (issuer, serial, ski) = cert_ids(&signer.cert);
    let (sid, version) = if signer.by_ski {
        (tlv(0x80, &ski.expect("certificate has a SKI")), 3)
    } else {
        (seq(&[issuer.clone(), serial.clone()]), 1)
    };
    let (digest_alg, sig_alg) = signer.key.algorithms();
    let mut parts = vec![uint(&[version]), sid, digest_alg];
    let to_sign = if signer.signed_attrs {
        let mut attrs = vec![
            seq(&[
                oid("1.2.840.113549.1.9.3"),
                set(&[oid("1.2.840.113549.1.9.16.1.4")]),
            ]),
            seq(&[
                oid("1.2.840.113549.1.9.4"),
                set(&[octets(&signer.key.digest(tst))]),
            ]),
        ];
        let issuer_serial = seq(&[seq(&[ctx(4, &issuer)]), serial]);
        match signer.signing_cert {
            SigningCert::V2 => attrs.push(seq(&[
                oid("1.2.840.113549.1.9.16.2.47"),
                set(&[seq(&[seq(&[seq(&[
                    octets(&sha256(&signer.cert)),
                    issuer_serial,
                ])])])]),
            ])),
            SigningCert::V1 => attrs.push(seq(&[
                oid("1.2.840.113549.1.9.16.2.12"),
                set(&[seq(&[seq(&[seq(&[
                    octets(&Sha1::digest(&signer.cert)),
                    issuer_serial,
                ])])])]),
            ])),
            SigningCert::Wrong => attrs.push(seq(&[
                oid("1.2.840.113549.1.9.16.2.47"),
                set(&[seq(&[seq(&[seq(&[octets(&sha256(&local("ca.cer")))])])])]),
            ])),
            SigningCert::V2ExplicitSha256 => attrs.push(seq(&[
                oid("1.2.840.113549.1.9.16.2.47"),
                set(&[seq(&[seq(&[seq(&[
                    seq(&[oid(SHA256)]),
                    octets(&sha256(&signer.cert)),
                ])])])]),
            ])),
            SigningCert::Absent => {}
        }
        let attrs = set(&attrs);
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
    seq(&parts)
}

/// A token (`ContentInfo`) over `tst` signed by every signer, carrying `certs`.
pub fn token(tst: &[u8], signers: &[&Signer], certs: &[Vec<u8>]) -> Vec<u8> {
    let infos: Vec<Vec<u8>> = signers.iter().map(|s| signer_info(s, tst)).collect();
    let mut digest_algs: Vec<Vec<u8>> = signers.iter().map(|s| s.key.algorithms().0).collect();
    digest_algs.dedup();
    let mut sd = vec![
        uint(&[3]),
        set(&digest_algs),
        seq(&[oid("1.2.840.113549.1.9.16.1.4"), ctx(0, &octets(tst))]),
    ];
    if !certs.is_empty() {
        sd.push(ctx(0, &certs.concat()));
    }
    sd.push(set(&infos));
    seq(&[oid("1.2.840.113549.1.7.2"), ctx(0, &seq(&sd))])
}

/// A P-384 token from the `p384` fixture key over a `TSTInfo` with the given `genTime`.
pub fn p384_token(gen_time: &str) -> Vec<u8> {
    let signer = Signer::new(Key::p384("p384"), "p384");
    let cert = signer.cert.clone();
    token(&tst_info(&imprint(), gen_time, None), &[&signer], &[cert])
}

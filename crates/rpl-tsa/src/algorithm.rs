//! The D51 algorithm floor, and signature verification for the algorithms it allows.
//!
//! Allowed: RSA with a modulus of at least 3072 bits, PKCS#1 v1.5 or PSS, with SHA-256, SHA-384
//! or SHA-512; and ECDSA on P-384 with SHA-384 or SHA-512. Everything else is a
//! [`Disallowed`] error naming what was found.

use core::fmt;

use der::asn1::{ObjectIdentifier, UintRef};
use der::{Decode, Encode, Sequence, Tagged};
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::asn1::RsaPssParams;
use crate::error::{Disallowed, TsaError, malformed};

/// Object identifiers used by the verifier.
pub(crate) mod oid {
    use der::asn1::ObjectIdentifier as Oid;

    pub const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
    pub const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
    pub const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");

    pub const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
    pub const MGF1: Oid = Oid::new_unwrap("1.2.840.113549.1.1.8");
    pub const RSASSA_PSS: Oid = Oid::new_unwrap("1.2.840.113549.1.1.10");
    pub const SHA256_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
    pub const SHA384_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.12");
    pub const SHA512_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.13");

    pub const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
    pub const SECP384R1: Oid = Oid::new_unwrap("1.3.132.0.34");
    pub const ECDSA_WITH_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
    pub const ECDSA_WITH_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
    pub const ECDSA_WITH_SHA512: Oid = Oid::new_unwrap("1.2.840.10045.4.3.4");

    pub const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
    pub const CT_TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");
    pub const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
    pub const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
    pub const SIGNING_CERTIFICATE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.2.12");
    pub const SIGNING_CERTIFICATE_V2: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.2.47");
    pub const CMS_ALGORITHM_PROTECTION: Oid = Oid::new_unwrap("1.2.840.113549.1.9.52");

    pub const KP_TIME_STAMPING: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.8");
    pub const ANY_EXTENDED_KEY_USAGE: Oid = Oid::new_unwrap("2.5.29.37.0");
}

/// The smallest RSA modulus D51 allows, in bits.
pub const MIN_RSA_BITS: u32 = 3072;

/// The largest RSA modulus accepted, in bits: the `rsa` crate's own ceiling, which also bounds
/// the cost of a verification. A larger key is [`TsaError::Malformed`].
pub const MAX_RSA_BITS: u32 = 8192;

/// A SHA-2 digest the verifier accepts.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        })
    }
}

impl HashAlgorithm {
    /// The digest of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        match oid {
            oid::SHA256 => Some(Self::Sha256),
            oid::SHA384 => Some(Self::Sha384),
            oid::SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// A signature algorithm D51 allows, as a verified token used it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2).
    RsaPkcs1v15 {
        /// The modulus length in bits (at least 3072).
        modulus_bits: u32,
        /// The digest signed.
        hash: HashAlgorithm,
    },
    /// RSASSA-PSS (RFC 8017 §8.1) with MGF1 over the same digest.
    RsaPss {
        /// The modulus length in bits (at least 3072).
        modulus_bits: u32,
        /// The digest signed (and MGF1's digest).
        hash: HashAlgorithm,
        /// The salt length in bytes.
        salt_len: u32,
    },
    /// ECDSA on P-384 (FIPS 186-5).
    EcdsaP384 {
        /// The digest signed (SHA-384 or SHA-512).
        hash: HashAlgorithm,
    },
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaPkcs1v15 { modulus_bits, hash } => {
                write!(f, "RSA-{modulus_bits} PKCS#1 v1.5 with {hash}")
            }
            Self::RsaPss {
                modulus_bits,
                hash,
                salt_len,
            } => write!(
                f,
                "RSA-{modulus_bits} PSS with {hash} (salt {salt_len} bytes)"
            ),
            Self::EcdsaP384 { hash } => write!(f, "ECDSA P-384 with {hash}"),
        }
    }
}

/// Whether an `AlgorithmIdentifier`'s parameters are absent or NULL, as SHA-2, RSA PKCS#1 and
/// ECDSA identifiers allow (RFC 5754 §2, RFC 4055 §5, RFC 5758 §3.2).
fn params_absent_or_null(alg: &AlgorithmIdentifierOwned) -> bool {
    alg.parameters
        .as_ref()
        .is_none_or(|p| p.tag() == der::Tag::Null && p.value().is_empty())
}

/// A SHA-2 digest from a `DigestAlgorithmIdentifier`.
pub(crate) fn digest_algorithm(alg: &AlgorithmIdentifierOwned) -> Result<HashAlgorithm, TsaError> {
    let hash = HashAlgorithm::from_oid(alg.oid).ok_or_else(|| Disallowed::Hash {
        oid: alg.oid.to_string(),
    })?;
    if !params_absent_or_null(alg) {
        return Err(TsaError::AlgorithmMismatch(
            "digest algorithm parameters must be absent or NULL",
        ));
    }
    Ok(hash)
}

/// Whether two algorithm identifiers name the same algorithm, treating absent and NULL
/// parameters alike (RFC 6211 comparisons).
pub(crate) fn same_algorithm(a: &AlgorithmIdentifierOwned, b: &AlgorithmIdentifierOwned) -> bool {
    a.oid == b.oid
        && (a.parameters == b.parameters || (params_absent_or_null(a) && params_absent_or_null(b)))
}

/// The bit length of a big-endian unsigned integer with no leading zero bytes.
fn modulus_bits(be: &[u8]) -> u32 {
    match be.first() {
        None => 0,
        Some(first) => {
            let len = u32::try_from(be.len()).unwrap_or(u32::MAX);
            len.saturating_sub(1).saturating_mul(8) + (8 - first.leading_zeros())
        }
    }
}

/// A signer's public key that D51 allows.
pub(crate) enum SignerKey {
    Rsa(rsa::PublicKey, u32),
    P384(p384::ecdsa::VerifyingKey),
}

/// The `subjectPublicKey` bytes, which must be a whole number of octets.
fn key_bits(spki: &SubjectPublicKeyInfoOwned) -> Result<&[u8], TsaError> {
    spki.subject_public_key
        .as_bytes()
        .ok_or(TsaError::Malformed {
            what: "subjectPublicKey",
            detail: "BIT STRING has unused bits".into(),
        })
}

/// Classifies the certificate's key against D51, rejecting anything else.
///
/// RSA keys must be `rsaEncryption` keys; an `id-RSASSA-PSS` `SubjectPublicKeyInfo` (RFC 4055
/// §1.2) is rejected as [`Disallowed::KeyAlgorithm`] (fail closed: no public authority uses one).
/// An `rsaEncryption` key may still sign with PSS.
pub(crate) fn signer_key(spki: &SubjectPublicKeyInfoOwned) -> Result<SignerKey, TsaError> {
    match spki.algorithm.oid {
        oid::RSA_ENCRYPTION => {
            if !params_absent_or_null(&spki.algorithm) {
                return Err(TsaError::AlgorithmMismatch(
                    "rsaEncryption key parameters must be absent or NULL",
                ));
            }
            let pkcs1 = rsa::pkcs1::RsaPublicKey::<UintRef<'_>>::from_der(key_bits(spki)?)
                .map_err(malformed("RSA public key"))?;
            let bits = modulus_bits(pkcs1.modulus.as_bytes());
            if bits < MIN_RSA_BITS {
                return Err(Disallowed::RsaModulusTooSmall { bits }.into());
            }
            let key = rsa::PublicKey::try_from(pkcs1).map_err(|e| TsaError::Malformed {
                what: "RSA public key",
                detail: e.to_string(),
            })?;
            Ok(SignerKey::Rsa(key, bits))
        }
        oid::EC_PUBLIC_KEY => {
            let curve = match &spki.algorithm.parameters {
                Some(p) if p.tag() == der::Tag::ObjectIdentifier => p
                    .decode_as::<ObjectIdentifier>()
                    .map_err(malformed("EC curve"))?,
                Some(p) if p.tag() == der::Tag::Null => {
                    return Err(Disallowed::Curve {
                        curve: "implicit".into(),
                    }
                    .into());
                }
                Some(_) => {
                    return Err(Disallowed::Curve {
                        curve: "specified".into(),
                    }
                    .into());
                }
                None => {
                    return Err(TsaError::AlgorithmMismatch(
                        "EC key without curve parameters",
                    ));
                }
            };
            if curve != oid::SECP384R1 {
                return Err(Disallowed::Curve {
                    curve: curve.to_string(),
                }
                .into());
            }
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bits(spki)?).map_err(|_| {
                TsaError::Malformed {
                    what: "P-384 public key",
                    detail: "not a valid SEC1 point".into(),
                }
            })?;
            Ok(SignerKey::P384(vk))
        }
        other => Err(Disallowed::KeyAlgorithm {
            oid: other.to_string(),
        }
        .into()),
    }
}

/// Resolves the `SignerInfo`'s signature algorithm against the key and the `digestAlgorithm`.
///
/// Where the signature algorithm names a digest (`sha384WithRSAEncryption`, ECDSA, PSS), it must
/// equal the `digestAlgorithm`, which also hashes the signed attributes (RFC 5652 §5.4).
pub(crate) fn signature_algorithm(
    key: &SignerKey,
    sig_alg: &AlgorithmIdentifierOwned,
    digest: HashAlgorithm,
) -> Result<SignatureAlgorithm, TsaError> {
    let named = |hash: HashAlgorithm| -> Result<HashAlgorithm, TsaError> {
        if hash == digest {
            Ok(hash)
        } else {
            Err(TsaError::AlgorithmMismatch(
                "the signature algorithm's digest differs from the digestAlgorithm",
            ))
        }
    };
    match (key, sig_alg.oid) {
        (SignerKey::Rsa(_, bits), oid::RSA_ENCRYPTION) => {
            if !params_absent_or_null(sig_alg) {
                return Err(TsaError::AlgorithmMismatch(
                    "rsaEncryption parameters must be absent or NULL",
                ));
            }
            Ok(SignatureAlgorithm::RsaPkcs1v15 {
                modulus_bits: *bits,
                hash: digest,
            })
        }
        (
            SignerKey::Rsa(_, bits),
            o @ (oid::SHA256_WITH_RSA | oid::SHA384_WITH_RSA | oid::SHA512_WITH_RSA),
        ) => {
            if !params_absent_or_null(sig_alg) {
                return Err(TsaError::AlgorithmMismatch(
                    "PKCS#1 v1.5 parameters must be absent or NULL",
                ));
            }
            let hash = match o {
                oid::SHA256_WITH_RSA => HashAlgorithm::Sha256,
                oid::SHA384_WITH_RSA => HashAlgorithm::Sha384,
                _ => HashAlgorithm::Sha512,
            };
            Ok(SignatureAlgorithm::RsaPkcs1v15 {
                modulus_bits: *bits,
                hash: named(hash)?,
            })
        }
        (SignerKey::Rsa(_, bits), oid::RSASSA_PSS) => {
            let (hash, salt_len) = pss_params(sig_alg)?;
            Ok(SignatureAlgorithm::RsaPss {
                modulus_bits: *bits,
                hash: named(hash)?,
                salt_len,
            })
        }
        (
            SignerKey::P384(_),
            o @ (oid::ECDSA_WITH_SHA256 | oid::ECDSA_WITH_SHA384 | oid::ECDSA_WITH_SHA512),
        ) => {
            if sig_alg.parameters.is_some() {
                return Err(TsaError::AlgorithmMismatch(
                    "ECDSA parameters must be absent",
                ));
            }
            let hash = match o {
                oid::ECDSA_WITH_SHA256 => HashAlgorithm::Sha256,
                oid::ECDSA_WITH_SHA384 => HashAlgorithm::Sha384,
                _ => HashAlgorithm::Sha512,
            };
            if hash == HashAlgorithm::Sha256 {
                return Err(Disallowed::EcdsaHash { hash }.into());
            }
            Ok(SignatureAlgorithm::EcdsaP384 { hash: named(hash)? })
        }
        (
            SignerKey::Rsa(..),
            oid::ECDSA_WITH_SHA256 | oid::ECDSA_WITH_SHA384 | oid::ECDSA_WITH_SHA512,
        )
        | (
            SignerKey::P384(_),
            oid::RSA_ENCRYPTION
            | oid::SHA256_WITH_RSA
            | oid::SHA384_WITH_RSA
            | oid::SHA512_WITH_RSA
            | oid::RSASSA_PSS,
        ) => Err(TsaError::AlgorithmMismatch(
            "the signature algorithm doesn't match the certificate's key",
        )),
        (_, other) => Err(Disallowed::SignatureAlgorithm {
            oid: other.to_string(),
        }
        .into()),
    }
}

/// The algorithm a pinned issuing CA's `key` signed a certificate with, if allowed: for an RSA
/// key, `sha256WithRSAEncryption`, `sha384WithRSAEncryption` or `sha512WithRSAEncryption` with
/// absent or NULL parameters; for a P-384 key, `ecdsa-with-SHA384` with absent parameters.
/// RSASSA-PSS isn't allowed here: no listed authority's CA signs with it (checked against the
/// six D61 authorities' tokens, 2026-12-10), so it stays closed until one does.
pub(crate) fn certificate_signature_algorithm(
    key: &SignerKey,
    sig_alg: &AlgorithmIdentifierOwned,
) -> Option<SignatureAlgorithm> {
    match (key, sig_alg.oid) {
        (SignerKey::Rsa(_, bits), o)
            if matches!(
                o,
                oid::SHA256_WITH_RSA | oid::SHA384_WITH_RSA | oid::SHA512_WITH_RSA
            ) && params_absent_or_null(sig_alg) =>
        {
            let hash = match o {
                oid::SHA256_WITH_RSA => HashAlgorithm::Sha256,
                oid::SHA384_WITH_RSA => HashAlgorithm::Sha384,
                _ => HashAlgorithm::Sha512,
            };
            Some(SignatureAlgorithm::RsaPkcs1v15 {
                modulus_bits: *bits,
                hash,
            })
        }
        (SignerKey::P384(_), oid::ECDSA_WITH_SHA384) if sig_alg.parameters.is_none() => {
            Some(SignatureAlgorithm::EcdsaP384 {
                hash: HashAlgorithm::Sha384,
            })
        }
        _ => None,
    }
}

/// The digest and salt length of `RSASSA-PSS-params`, which must use MGF1 over the same digest
/// and trailer field 1. The SHA-1 defaults are disallowed.
fn pss_params(sig_alg: &AlgorithmIdentifierOwned) -> Result<(HashAlgorithm, u32), TsaError> {
    let params = sig_alg
        .parameters
        .as_ref()
        .ok_or(Disallowed::PssParameters("absent (SHA-1 defaults)"))?;
    let p: RsaPssParams = params.decode_as().map_err(malformed("RSASSA-PSS-params"))?;
    if params.to_der().map_err(malformed("RSASSA-PSS-params"))?
        != p.to_der().map_err(malformed("RSASSA-PSS-params"))?
    {
        return Err(TsaError::NotCanonical("RSASSA-PSS-params"));
    }
    let hash_alg = p
        .hash_algorithm
        .as_ref()
        .ok_or(Disallowed::PssParameters("SHA-1 default digest"))?;
    let hash = digest_algorithm(hash_alg)?;
    let mgf = p
        .mask_gen_algorithm
        .as_ref()
        .ok_or(Disallowed::PssParameters("MGF1 with SHA-1 default"))?;
    if mgf.oid != oid::MGF1 {
        return Err(Disallowed::PssParameters("mask generation function is not MGF1").into());
    }
    let mgf_hash: AlgorithmIdentifierOwned = mgf
        .parameters
        .as_ref()
        .ok_or(Disallowed::PssParameters("MGF1 without a digest"))?
        .decode_as()
        .map_err(malformed("MGF1 parameters"))?;
    if digest_algorithm(&mgf_hash)? != hash {
        return Err(
            Disallowed::PssParameters("MGF1 digest differs from the signature digest").into(),
        );
    }
    // DER omits a value equal to its DEFAULT, so explicit 20 and 1 are not canonical.
    match p.trailer_field {
        None => {}
        Some(1) => {
            return Err(TsaError::NotCanonical(
                "RSASSA-PSS-params (explicit default trailerField)",
            ));
        }
        Some(_) => return Err(Disallowed::PssParameters("trailer field is not 1").into()),
    }
    // Any salt length RFC 4055 allows is accepted, 0 included: PSS security against forgery
    // doesn't rest on the salt.
    let salt_len = match p.salt_length {
        None => 20,
        Some(20) => {
            return Err(TsaError::NotCanonical(
                "RSASSA-PSS-params (explicit default saltLength)",
            ));
        }
        Some(n) => n,
    };
    Ok((hash, salt_len))
}

/// `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 3279 §2.2.3).
#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Verifies `signature` over `message` (the DER of the signed attributes).
pub(crate) fn verify_signature(
    key: &SignerKey,
    alg: SignatureAlgorithm,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TsaError> {
    match (key, alg) {
        (SignerKey::Rsa(k, _), SignatureAlgorithm::RsaPkcs1v15 { hash, .. }) => {
            let scheme = match hash {
                HashAlgorithm::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
                HashAlgorithm::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
                HashAlgorithm::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
            };
            k.verify(scheme, &hash.digest(message), signature)
                .map_err(|_| TsaError::BadSignature)
        }
        (SignerKey::Rsa(k, _), SignatureAlgorithm::RsaPss { hash, salt_len, .. }) => {
            let salt = usize::try_from(salt_len).map_err(|_| TsaError::BadSignature)?;
            let hashed = hash.digest(message);
            let r = match hash {
                HashAlgorithm::Sha256 => {
                    k.verify(rsa::Pss::<Sha256>::new_with_salt(salt), &hashed, signature)
                }
                HashAlgorithm::Sha384 => {
                    k.verify(rsa::Pss::<Sha384>::new_with_salt(salt), &hashed, signature)
                }
                HashAlgorithm::Sha512 => {
                    k.verify(rsa::Pss::<Sha512>::new_with_salt(salt), &hashed, signature)
                }
            };
            r.map_err(|_| TsaError::BadSignature)
        }
        (SignerKey::P384(vk), SignatureAlgorithm::EcdsaP384 { hash }) => {
            let sv = EcdsaSigValue::from_der(signature).map_err(|_| TsaError::BadSignature)?;
            if sv.to_der().ok().as_deref() != Some(signature) {
                return Err(TsaError::BadSignature);
            }
            let (r, s) = (sv.r.as_bytes(), sv.s.as_bytes());
            if r.len() > 48 || s.len() > 48 {
                return Err(TsaError::BadSignature);
            }
            let mut fixed = [0u8; 96];
            fixed[48 - r.len()..48].copy_from_slice(r);
            fixed[96 - s.len()..].copy_from_slice(s);
            let sig =
                p384::ecdsa::Signature::from_slice(&fixed).map_err(|_| TsaError::BadSignature)?;
            let prehash = hash.digest(message);
            vk.verify_prehash(&prehash, &sig)
                .map_err(|_| TsaError::BadSignature)
        }
        _ => Err(TsaError::AlgorithmMismatch(
            "the signature algorithm doesn't match the certificate's key",
        )),
    }
}

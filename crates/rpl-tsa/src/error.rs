//! Why a token, a response or a request was rejected.

use crate::algorithm::HashAlgorithm;

/// An algorithm or key that D51 doesn't allow, or that this crate doesn't recognise.
///
/// D51 allows RSA with a modulus of at least 3072 bits (PKCS#1 v1.5 or PSS) with SHA-256, SHA-384
/// or SHA-512, and ECDSA on P-384 with SHA-384 or SHA-512. Everything else lands here.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Disallowed {
    /// An RSA key whose modulus is shorter than 3072 bits (for example RSA-2048).
    #[error("RSA modulus of {bits} bits (at least 3072 required)")]
    RsaModulusTooSmall {
        /// The modulus length in bits.
        bits: u32,
    },
    /// An elliptic-curve key on a curve other than P-384 (for example P-256), given by the
    /// dotted OID of the named curve, or `"implicit"`/`"specified"` for non-named curves.
    #[error("elliptic curve {curve} (only P-384 is allowed)")]
    Curve {
        /// The curve's OID in dotted form.
        curve: String,
    },
    /// A public-key algorithm other than RSA or EC (for example Ed25519), by dotted OID.
    #[error("public-key algorithm {oid} is not allowed")]
    KeyAlgorithm {
        /// The `SubjectPublicKeyInfo` algorithm OID.
        oid: String,
    },
    /// A signature algorithm that isn't RSA PKCS#1 v1.5, RSA-PSS or ECDSA with SHA-2, by dotted
    /// OID.
    #[error("signature algorithm {oid} is not allowed")]
    SignatureAlgorithm {
        /// The `SignerInfo` signature algorithm OID.
        oid: String,
    },
    /// A digest other than SHA-256, SHA-384 or SHA-512 (for example SHA-1), by dotted OID.
    #[error("digest algorithm {oid} is not allowed")]
    Hash {
        /// The digest algorithm OID.
        oid: String,
    },
    /// ECDSA on P-384 with a digest shorter than SHA-384.
    #[error("ECDSA P-384 with {hash} (SHA-384 or SHA-512 required)")]
    EcdsaHash {
        /// The digest the signature used.
        hash: HashAlgorithm,
    },
    /// RSA-PSS with a mask generation function other than MGF1 over the signature's own digest,
    /// or a trailer field other than 1.
    #[error("RSA-PSS parameters are not allowed: {0}")]
    PssParameters(&'static str),
}

/// Why verification failed.
///
/// Every failure is an error value: malformed input never panics.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TsaError {
    /// The input isn't valid DER for the structure named.
    #[error("malformed {what}: {detail}")]
    Malformed {
        /// The structure that failed to decode.
        what: &'static str,
        /// The decoder's message.
        detail: String,
    },
    /// An input is longer than its limit (see [`crate::limits`]); checked before decoding.
    #[error("{what} is {len} bytes, more than the limit of {max}")]
    TooLarge {
        /// The input.
        what: &'static str,
        /// Its length in bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// A collection inside the named structure (or the list of tokens or certificates passed
    /// in) has more elements than its limit (see [`crate::limits`]).
    #[error("too many elements in {0}")]
    TooMany(&'static str),
    /// The authority list is invalid: empty pins, more than
    /// [`crate::limits::MAX_PINS_PER_AUTHORITY`] pins for one name, more than
    /// [`crate::limits::MAX_AUTHORITIES`] entries, or one pin listed under two names.
    #[error("invalid authority list: {0}")]
    InvalidAuthorities(&'static str),
    /// The input has bytes after the end of its outer DER value.
    #[error("{0} has trailing bytes")]
    TrailingBytes(&'static str),
    /// The input decodes, but isn't canonical DER (re-encoding it gives different bytes, for
    /// example an unsorted SET OF or an explicitly encoded DEFAULT).
    #[error("{0} is not canonical DER")]
    NotCanonical(&'static str),
    /// The `ContentInfo` isn't `id-signedData`.
    #[error("content type {0} is not id-signedData")]
    NotSignedData(String),
    /// The encapsulated content type isn't `id-ct-TSTInfo`.
    #[error("encapsulated content type {0} is not id-ct-TSTInfo")]
    NotTstInfo(String),
    /// The `SignedData` has no encapsulated content (a detached signature).
    #[error("the SignedData has no encapsulated TSTInfo")]
    MissingContent,
    /// The `SignedData` doesn't have exactly one `SignerInfo`.
    #[error("{0} SignerInfos (exactly one required)")]
    SignerCount(usize),
    /// No certificate in the token (or supplied out of band) matches the `SignerIdentifier`.
    #[error("the signer's certificate is not in the token")]
    SignerCertificateNotFound,
    /// More than one different certificate matches the `SignerIdentifier`.
    #[error("more than one certificate matches the SignerIdentifier")]
    AmbiguousSigner,
    /// Under [`crate::PinKind::SigningCertificate`]: the signer's certificate isn't pinned by any
    /// of the given authorities.
    #[error("certificate {} is not pinned by any authority", hex(.cert_sha256))]
    UnpinnedCertificate {
        /// SHA-256 of the signer's certificate (DER).
        cert_sha256: [u8; 32],
    },
    /// The key, signature algorithm or digest isn't allowed (D51).
    #[error("disallowed algorithm: {0}")]
    Disallowed(Disallowed),
    /// The algorithms in the token contradict each other or the key (for example
    /// `sha256WithRSAEncryption` with a SHA-384 `digestAlgorithm`, or ECDSA with an RSA key).
    #[error("inconsistent algorithms: {0}")]
    AlgorithmMismatch(&'static str),
    /// The `SignerInfo` has no signed attributes (RFC 3161 tokens must have them).
    #[error("the SignerInfo has no signed attributes")]
    MissingSignedAttributes,
    /// A signed attribute is missing, repeated, multi-valued or wrong.
    #[error("signed attribute: {0}")]
    SignedAttribute(&'static str),
    /// The `message-digest` attribute doesn't match the digest of the `TSTInfo`.
    #[error("the message-digest attribute does not match the TSTInfo")]
    MessageDigestMismatch,
    /// Neither `signingCertificate` nor `signingCertificateV2` is among the signed attributes.
    #[error("no signingCertificate or signingCertificateV2 attribute")]
    MissingSigningCertificate,
    /// The `ESSCertID` or `ESSCertIDv2` doesn't identify the signer's certificate.
    #[error("the signing-certificate attribute does not identify the signer: {0}")]
    SigningCertificateMismatch(&'static str),
    /// The signature over the signed attributes doesn't verify.
    #[error("the signature does not verify")]
    BadSignature,
    /// The certificate's extended key usage isn't exactly `id-kp-timeStamping`, marked critical.
    #[error("extended key usage: {0}")]
    ExtendedKeyUsage(&'static str),
    /// The certificate's key usage, present, allows neither `digitalSignature` nor
    /// `nonRepudiation`.
    #[error("key usage allows neither digitalSignature nor nonRepudiation")]
    KeyUsage,
    /// The signer's certificate is a CA (`basicConstraints` with `cA` true), or its
    /// `basicConstraints` extension is malformed or repeated. A timestamp authority's signing
    /// certificate is an end-entity certificate (RFC 3161 §2.3).
    #[error("the signer's certificate: basicConstraints {0}")]
    SignerBasicConstraints(&'static str),
    /// Under [`crate::PinKind::IssuingCa`]: no certificate in the token's `certificates` has a
    /// SHA-256 equal to any authority's pin.
    #[error("no certificate in the token is a pinned issuing CA")]
    NoPinnedIssuer,
    /// Under [`crate::PinKind::IssuingCa`]: the token carries a pinned certificate, but it isn't
    /// a valid issuer of the signer's certificate. With several pinned certificates in the
    /// token, the first that fails is reported.
    #[error("pinned certificate {} is not a valid issuer of the signer's certificate: {error}", hex(.cert_sha256))]
    Issuer {
        /// SHA-256 of the pinned certificate (DER).
        cert_sha256: [u8; 32],
        /// What it failed.
        error: IssuerError,
    },
    /// Under [`crate::PinKind::IssuingCa`]: valid issuers of the signer's certificate are
    /// pinned by two different authorities, so the token could count for either. It counts for
    /// neither (fail closed).
    #[error("the token's issuing CA is pinned by two different authorities")]
    AmbiguousAuthority,
    /// `genTime` isn't within the certificate's validity period.
    #[error(
        "genTime {gen_time_ms} ms is outside the certificate validity [{not_before_ms}, {not_after_ms}] ms"
    )]
    OutsideValidity {
        /// `genTime`, floored to whole seconds, in Unix milliseconds.
        gen_time_ms: u64,
        /// `notBefore` in Unix milliseconds.
        not_before_ms: u64,
        /// `notAfter` in Unix milliseconds.
        not_after_ms: u64,
    },
    /// The `TSTInfo` version isn't 1.
    #[error("TSTInfo version is not 1")]
    TstInfoVersion,
    /// The `TSTInfo` carries a critical extension this crate doesn't understand.
    #[error("unsupported critical TSTInfo extension {0}")]
    CriticalExtension(String),
    /// The `messageImprint` hash algorithm isn't SHA-256.
    #[error("messageImprint algorithm {0} is not SHA-256")]
    ImprintAlgorithm(String),
    /// The `messageImprint` doesn't match the expected digest.
    #[error("messageImprint does not match the expected checkpoint digest")]
    ImprintMismatch,
    /// The caller gave a nonce and the token's nonce is absent or different.
    #[error("nonce mismatch")]
    NonceMismatch,
    /// `genTime` isn't a DER `GeneralizedTime` (`YYYYMMDDHHMMSS[.f]Z`), is before 1970, or
    /// doesn't fit in Unix milliseconds.
    #[error("invalid genTime: {0}")]
    GenTime(&'static str),
    /// The `TimeStampResp` status is neither granted (0) nor grantedWithMods (1).
    #[error("time-stamp response status {status} (not granted){}", .text.as_deref().map(|t| format!(": {t}")).unwrap_or_default())]
    NotGranted {
        /// The `PKIStatus` value.
        status: i64,
        /// The joined `statusString`, if any.
        text: Option<String>,
    },
    /// The `TimeStampResp` is granted but carries no token.
    #[error("the time-stamp response carries no token")]
    MissingToken,
}

/// Why a pinned certificate in a token isn't a valid issuer of the signer's certificate, under
/// [`crate::PinKind::IssuingCa`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IssuerError {
    /// Its subject isn't (as DER) the signer certificate's issuer.
    #[error("its subject is not the signer certificate's issuer")]
    SubjectMismatch,
    /// It isn't a CA: `basicConstraints` is absent, malformed, repeated, or has `cA` false.
    #[error("not a CA: basicConstraints {0}")]
    NotCa(&'static str),
    /// Its key usage, present, doesn't include `keyCertSign`, or is malformed or repeated.
    #[error("its key usage doesn't allow keyCertSign")]
    KeyUsage,
    /// Its extended key usage, present, contains neither `id-kp-timeStamping` nor
    /// `anyExtendedKeyUsage`, or is malformed or repeated (defence in depth: the pin is of a CA
    /// that may issue timestamping certificates). Its absence and its criticality don't matter.
    #[error("its extended key usage {0}")]
    ExtendedKeyUsage(&'static str),
    /// Its key isn't allowed (D51: RSA-3072 or larger, or P-384).
    #[error("its key is not allowed: {0}")]
    Key(Disallowed),
    /// Its key doesn't decode.
    #[error("its key is malformed: {0}")]
    MalformedKey(String),
    /// The signer certificate's signature algorithm isn't allowed for this issuer's key
    /// (`sha256`/`sha384`/`sha512WithRSAEncryption` for an RSA key, `ecdsa-with-SHA384` for a
    /// P-384 key), by dotted OID, or it differs from the certificate's
    /// `tbsCertificate.signature`.
    #[error("the signer certificate's signature algorithm {0} is not allowed for this issuer")]
    SignatureAlgorithm(String),
    /// The signer certificate's signature doesn't verify under its public key.
    #[error("the signer certificate's signature does not verify under it")]
    BadSignature,
    /// `genTime` isn't within its validity period.
    #[error(
        "genTime {gen_time_ms} ms is outside its validity [{not_before_ms}, {not_after_ms}] ms"
    )]
    OutsideValidity {
        /// `genTime`, floored to whole seconds, in Unix milliseconds.
        gen_time_ms: u64,
        /// `notBefore` in Unix milliseconds.
        not_before_ms: u64,
        /// `notAfter` in Unix milliseconds.
        not_after_ms: u64,
    },
}

impl From<Disallowed> for TsaError {
    fn from(d: Disallowed) -> Self {
        Self::Disallowed(d)
    }
}

/// Lowercase hex, for messages.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A `der` error, wrapped with the structure being decoded.
pub(crate) fn malformed(what: &'static str) -> impl FnOnce(der::Error) -> TsaError {
    move |e| match e.kind() {
        der::ErrorKind::TrailingData { .. } => TsaError::TrailingBytes(what),
        // Raised by `cms::Bounded`: a collection over its limit, or a SET OF out of DER order.
        der::ErrorKind::Overlength => TsaError::TooMany(what),
        der::ErrorKind::SetOrdering | der::ErrorKind::Noncanonical { .. } => {
            TsaError::NotCanonical(what)
        }
        _ => TsaError::Malformed {
            what,
            detail: e.to_string(),
        },
    }
}

/// Decodes `bytes` as one complete DER value of type `T` and checks that re-encoding gives the
/// same bytes, so non-canonical encodings the decoder tolerates (an unsorted SET OF, an encoded
/// DEFAULT) are rejected too.
pub(crate) fn decode_strict<'a, T>(bytes: &'a [u8], what: &'static str) -> Result<T, TsaError>
where
    T: der::Decode<'a, Error = der::Error> + der::Encode,
{
    let value = T::from_der(bytes).map_err(malformed(what))?;
    if value.to_der().map_err(malformed(what))? != bytes {
        return Err(TsaError::NotCanonical(what));
    }
    Ok(value)
}

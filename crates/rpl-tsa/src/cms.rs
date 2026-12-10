//! The CMS structures (RFC 5652) a timestamp token uses, with `der` derives, and the bounded
//! collections every SET OF and SEQUENCE OF in an untrusted token decodes into.
//!
//! These replace the `cms` crate (only a release candidate supports `der` 0.8) and differ from it
//! in two ways that matter for untrusted input:
//!
//! - **No sorting.** A SET OF is decoded in its transmitted order and checked to be in DER order
//!   (each element's encoding no greater than the next's), in one linear pass. Nothing is sorted,
//!   so an attacker can't make the decoder do `O(n log n)` allocating comparisons.
//! - **Bounded counts.** Every collection has a maximum element count; one more is an error before
//!   it's decoded.
//!
//! The `SignedData` `certificates` SET is the one SET OF whose order isn't checked (most public
//! authorities send chain order; see [`SignedData`]).

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{
    Choice, Decode, DecodeValue, Encode, EncodeValue, ErrorKind, FixedTag, Header, Length, Reader,
    Sequence, Tag, Writer,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;

use crate::limits;

/// A SET OF (`SET = true`, checked to be in DER order) or SEQUENCE OF (`SET = false`) with at
/// most `MAX` elements, kept in transmitted order.
///
/// Exceeding `MAX` is a `der` [`ErrorKind::Overlength`] error and a SET OF out of DER order an
/// [`ErrorKind::SetOrdering`] error; [`crate::error::malformed`] turns them into
/// [`crate::TsaError::TooMany`] and [`crate::TsaError::NotCanonical`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Bounded<T, const MAX: usize, const SET: bool>(pub Vec<T>);

impl<T, const MAX: usize, const SET: bool> core::ops::Deref for Bounded<T, MAX, SET> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const MAX: usize, const SET: bool> FixedTag for Bounded<T, MAX, SET> {
    const TAG: Tag = if SET { Tag::Set } else { Tag::Sequence };
}

impl<'a, T, const MAX: usize, const SET: bool> DecodeValue<'a> for Bounded<T, MAX, SET>
where
    T: Decode<'a, Error = der::Error> + Encode,
{
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let mut items: Vec<T> = Vec::new();
        let mut previous: Option<Vec<u8>> = None;
        while !reader.is_finished() {
            if items.len() == MAX {
                return Err(ErrorKind::Overlength.into());
            }
            let item = T::decode(reader)?;
            if SET {
                let encoding = item.to_der()?;
                if previous.as_deref().is_some_and(|p| p > encoding.as_slice()) {
                    return Err(ErrorKind::SetOrdering.into());
                }
                previous = Some(encoding);
            }
            items.push(item);
        }
        Ok(Self(items))
    }
}

impl<T: Encode, const MAX: usize, const SET: bool> EncodeValue for Bounded<T, MAX, SET> {
    fn value_len(&self) -> der::Result<Length> {
        self.0
            .iter()
            .try_fold(Length::ZERO, |len, item| len + item.encoded_len()?)
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.0.iter().try_for_each(|item| item.encode(writer))
    }
}

/// `ContentInfo ::= SEQUENCE { contentType ContentType, content [0] EXPLICIT ANY }`
/// (RFC 5652 §3).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct ContentInfo {
    pub content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub content: Any,
}

/// `SignedData` (RFC 5652 §5.1).
///
/// ```text
/// SignedData ::= SEQUENCE {
///    version CMSVersion,
///    digestAlgorithms SET OF DigestAlgorithmIdentifier,
///    encapContentInfo EncapsulatedContentInfo,
///    certificates [0] IMPLICIT CertificateSet OPTIONAL,
///    crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
///    signerInfos SignerInfos }
/// ```
///
/// DER sorts a SET OF, but most public authorities send their certificates in chain order (8 of
/// the 11 tokens in `tests/fixtures/public`). The certificates aren't signed (the signer's is
/// bound by the `signingCertificate` attribute and its pin or its pinned issuer's signature; an
/// issuing CA by its pin), so their order is tolerated: they
/// decode as a bounded SEQUENCE OF under the same tag, which keeps the strict re-encoding check
/// exact for everything else. Each is kept as an opaque value; [`crate::verify`] decodes the
/// `Certificate` choices (SEQUENCE) strictly and ignores the other `CertificateChoices`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct SignedData {
    pub version: u8,
    pub digest_algorithms:
        Bounded<AlgorithmIdentifierOwned, { limits::MAX_DIGEST_ALGORITHMS }, true>,
    pub encap_content_info: EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub certificates: Option<Bounded<Any, { limits::MAX_CERTIFICATES }, false>>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub crls: Option<Bounded<Any, { limits::MAX_CRLS }, true>>,
    pub signer_infos: Bounded<SignerInfo, { limits::MAX_SIGNER_INFOS }, true>,
}

/// `EncapsulatedContentInfo ::= SEQUENCE { eContentType ContentType, eContent [0] EXPLICIT OCTET
/// STRING OPTIONAL }` (RFC 5652 §5.2).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct EncapsulatedContentInfo {
    pub econtent_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub econtent: Option<OctetString>,
}

/// `SignerInfo` (RFC 5652 §5.3).
///
/// ```text
/// SignerInfo ::= SEQUENCE {
///    version CMSVersion,
///    sid SignerIdentifier,
///    digestAlgorithm DigestAlgorithmIdentifier,
///    signedAttrs [0] IMPLICIT SignedAttributes OPTIONAL,
///    signatureAlgorithm SignatureAlgorithmIdentifier,
///    signature SignatureValue,
///    unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct SignerInfo {
    pub version: u8,
    pub sid: SignerIdentifier,
    pub digest_alg: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub signed_attrs: Option<Attributes>,
    pub signature_algorithm: AlgorithmIdentifierOwned,
    pub signature: OctetString,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub unsigned_attrs: Option<Attributes>,
}

/// `SET SIZE (1..MAX) OF Attribute`, bounded.
pub(crate) type Attributes = Bounded<Attribute, { limits::MAX_ATTRIBUTES }, true>;

/// `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }`
/// (RFC 5652 §5.3).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct Attribute {
    pub oid: ObjectIdentifier,
    pub values: Bounded<Any, { limits::MAX_ATTRIBUTE_VALUES }, true>,
}

/// `SignerIdentifier ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
/// subjectKeyIdentifier [0] SubjectKeyIdentifier }` (RFC 5652 §5.3).
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
pub(crate) enum SignerIdentifier {
    IssuerAndSerialNumber(IssuerAndSerialNumber),
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    SubjectKeyIdentifier(OctetString),
}

/// `IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }`
/// (RFC 5652 §10.2.4).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct IssuerAndSerialNumber {
    pub issuer: Name,
    pub serial_number: SerialNumber,
}

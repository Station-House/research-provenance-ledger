//! Token and response verification.

use std::collections::BTreeSet;

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignerIdentifier, SignerInfo};
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Encode, Tag, Tagged};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier};

use crate::algorithm::{
    self, HashAlgorithm, SignatureAlgorithm, digest_algorithm, oid, same_algorithm,
};
use crate::asn1::{
    CmsAlgorithmProtection, IssuerSerial, PkiStatusInfo, SignedData, SigningCertificate,
    SigningCertificateV2, TimeStampResp, TstInfo,
};
use crate::error::{TsaError, decode_strict, malformed};
use crate::time::{parse_generalized_time, secs_to_ms};

/// A timestamp authority pinned by the SHA-256 of its signing certificate (DER).
///
/// The pin is the whole trust anchor: there is no path validation to a root store and no
/// revocation checking. A certificate rotation at an authority therefore needs a new pin (in the
/// ledger, a `ParamChange` to `P_tsa_list`, SPEC §7.2 and §7.5).
///
/// Implemented for `(name, cert_sha256)` pairs; a caller with its own authority type (such as
/// `rpl-tlog`'s genesis `TimestampAuthority`) can implement it directly.
pub trait PinnedAuthority {
    /// The authority's name, as listed.
    fn name(&self) -> &str;
    /// SHA-256 of the authority's signing certificate (DER).
    fn cert_sha256(&self) -> &[u8; 32];
}

impl<N: AsRef<str>> PinnedAuthority for (N, [u8; 32]) {
    fn name(&self) -> &str {
        self.0.as_ref()
    }

    fn cert_sha256(&self) -> &[u8; 32] {
        &self.1
    }
}

impl<T: PinnedAuthority + ?Sized> PinnedAuthority for &T {
    fn name(&self) -> &str {
        (**self).name()
    }

    fn cert_sha256(&self) -> &[u8; 32] {
        (**self).cert_sha256()
    }
}

/// `TSTInfo`'s `accuracy` (RFC 3161 §2.4.2): absent fields are zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Accuracy {
    /// Whole seconds.
    pub seconds: u64,
    /// Milliseconds (0 to 999).
    pub millis: u16,
    /// Microseconds (0 to 999).
    pub micros: u16,
}

/// A verified time attestation: what one valid token says, and who said it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeAttestation {
    /// Index of the authority in the list the token was verified against.
    pub authority_index: usize,
    /// That authority's name.
    pub authority_name: String,
    /// `genTime` floored to whole seconds, in Unix milliseconds (a multiple of 1000; SPEC §7.2
    /// Granularity). An honest authority's clock read strictly less than
    /// `gen_time_ms + 1000` when it signed.
    pub gen_time_ms: u64,
    /// `serialNumber`, as the content octets of the DER INTEGER (big-endian two's complement).
    pub serial: Vec<u8>,
    /// The `policy` OID in dotted form.
    pub policy: String,
    /// The signature algorithm and key size.
    pub signature_algorithm: SignatureAlgorithm,
    /// SHA-256 of the signing certificate (DER), equal to the authority's pin.
    pub cert_sha256: [u8; 32],
    /// `accuracy`, if the token states one. Recorded, not checked.
    pub accuracy: Option<Accuracy>,
    /// The `tsa` field's `GeneralName`, DER-encoded, if present. Recorded, not checked.
    pub tsa_name: Option<Vec<u8>>,
    /// The `nonce`, as the content octets of the DER INTEGER, if present.
    pub nonce: Option<Vec<u8>>,
    /// The `ordering` flag. Recorded, not checked.
    pub ordering: bool,
}

/// Verifies an RFC 3161 timestamp token (a DER CMS `ContentInfo`) against a pinned authority
/// list.
///
/// `expected_imprint` is the SHA-256 the token must attest, for a checkpoint
/// [`crate::checkpoint_imprint`]. If `nonce` is given (big-endian unsigned, as sent in the
/// request), the token must carry the same nonce. The signer's certificate must be in the token
/// (requests set `certReq`); use [`verify_token_with_certificates`] to supply it out of band.
///
/// # Errors
///
/// Any check failing; see [`TsaError`]. The checks are listed in the crate documentation.
pub fn verify_token<A: PinnedAuthority>(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    nonce: Option<&[u8]>,
) -> Result<TimeAttestation, TsaError> {
    verify_token_with_certificates(token_der, expected_imprint, authorities, nonce, &[])
}

/// [`verify_token`], with extra DER certificates to search for the signer's certificate, for
/// tokens issued without `certReq`. The pin still decides trust.
///
/// # Errors
///
/// As [`verify_token`]; an extra certificate that isn't canonical DER is an error.
pub fn verify_token_with_certificates<A: PinnedAuthority>(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    nonce: Option<&[u8]>,
    extra_certificates: &[&[u8]],
) -> Result<TimeAttestation, TsaError> {
    // ContentInfo and SignedData, strictly.
    let content_info: ContentInfo = decode_strict(token_der, "ContentInfo")?;
    if content_info.content_type != oid::SIGNED_DATA {
        return Err(TsaError::NotSignedData(
            content_info.content_type.to_string(),
        ));
    }
    let signed_data_der = content_info
        .content
        .to_der()
        .map_err(malformed("SignedData"))?;
    let signed_data: SignedData = decode_strict(&signed_data_der, "SignedData")?;

    let encap = &signed_data.encap_content_info;
    if encap.econtent_type != oid::CT_TST_INFO {
        return Err(TsaError::NotTstInfo(encap.econtent_type.to_string()));
    }
    let econtent = encap.econtent.as_ref().ok_or(TsaError::MissingContent)?;
    if econtent.tag() != Tag::OctetString {
        return Err(TsaError::Malformed {
            what: "eContent",
            detail: "not a primitive OCTET STRING".into(),
        });
    }
    let tst_der = econtent.value();

    let signer_count = signed_data.signer_infos.0.len();
    if signer_count != 1 {
        return Err(TsaError::SignerCount(signer_count));
    }
    let signer = signed_data
        .signer_infos
        .0
        .iter()
        .next()
        .ok_or(TsaError::SignerCount(0))?;

    // The signer's certificate, and its pin.
    let cert = find_signer_certificate(&signed_data, signer, extra_certificates)?;
    let cert_der = cert.to_der().map_err(malformed("Certificate"))?;
    let cert_sha256: [u8; 32] = Sha256::digest(&cert_der).into();
    let authority_index = authorities
        .iter()
        .position(|a| *a.cert_sha256() == cert_sha256)
        .ok_or(TsaError::UnpinnedCertificate { cert_sha256 })?;

    // Algorithms (D51) before anything is hashed or verified.
    let key = algorithm::signer_key(cert.tbs_certificate().subject_public_key_info())?;
    let digest = digest_algorithm(&signer.digest_alg)?;
    let signature_algorithm =
        algorithm::signature_algorithm(&key, &signer.signature_algorithm, digest)?;

    // Signed attributes, then the signature over them.
    check_signed_attributes(signer, &cert, &cert_der, digest, tst_der)?;
    let signed_attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or(TsaError::MissingSignedAttributes)?;
    // RFC 5652 §5.4: the signature covers the DER of the attributes as a SET OF (tag 0x31), not
    // the [0] IMPLICIT encoding in the SignerInfo. Strict decoding makes this re-encoding equal
    // to the transmitted contents.
    let signed_attrs_der = signed_attrs
        .to_der()
        .map_err(malformed("signed attributes"))?;
    algorithm::verify_signature(
        &key,
        signature_algorithm,
        &signed_attrs_der,
        signer.signature.as_bytes(),
    )?;

    // The certificate's profile (RFC 3161 §2.3).
    check_certificate_profile(&cert)?;

    // TSTInfo, and genTime within the certificate's validity.
    let (tst, gen_time_ms) = check_tst_info(tst_der, expected_imprint, nonce, &cert)?;
    let accuracy = tst.accuracy.as_ref().map(|a| Accuracy {
        seconds: a.seconds.unwrap_or(0),
        millis: a.millis.unwrap_or(0),
        micros: a.micros.unwrap_or(0),
    });
    let tsa_name = tst
        .tsa
        .as_ref()
        .map(Encode::to_der)
        .transpose()
        .map_err(malformed("TSTInfo tsa"))?;

    Ok(TimeAttestation {
        authority_index,
        authority_name: authorities[authority_index].name().to_owned(),
        gen_time_ms,
        serial: tst.serial_number.as_bytes().to_vec(),
        policy: tst.policy.to_string(),
        signature_algorithm,
        cert_sha256,
        accuracy,
        tsa_name,
        nonce: tst.nonce.as_ref().map(|n| n.as_bytes().to_vec()),
        ordering: tst.ordering,
    })
}

/// Decodes and checks the `TSTInfo` (RFC 3161 §2.4.2): version 1, a SHA-256 `messageImprint`
/// equal to `expected_imprint`, the nonce if one is expected, no critical extensions, a valid
/// `accuracy`, and a `genTime` within the certificate's validity. Returns it with `genTime`
/// floored, in Unix milliseconds.
fn check_tst_info(
    tst_der: &[u8],
    expected_imprint: &[u8; 32],
    nonce: Option<&[u8]>,
    cert: &Certificate,
) -> Result<(TstInfo, u64), TsaError> {
    let tst: TstInfo = decode_strict(tst_der, "TSTInfo")?;
    if tst.version.as_bytes() != [1] {
        return Err(TsaError::TstInfoVersion);
    }
    let imprint = &tst.message_imprint;
    if imprint.hash_algorithm.oid != oid::SHA256
        || digest_algorithm(&imprint.hash_algorithm).is_err()
    {
        return Err(TsaError::ImprintAlgorithm(
            imprint.hash_algorithm.oid.to_string(),
        ));
    }
    if imprint.hashed_message.as_bytes() != expected_imprint {
        return Err(TsaError::ImprintMismatch);
    }
    if let Some(expected) = nonce
        && !tst
            .nonce
            .as_ref()
            .is_some_and(|n| same_unsigned(n, expected))
    {
        return Err(TsaError::NonceMismatch);
    }
    if let Some(ext) = tst
        .extensions
        .as_ref()
        .and_then(|e| e.iter().find(|x| x.critical == Some(true)))
    {
        return Err(TsaError::CriticalExtension(ext.extn_id.to_string()));
    }

    // genTime: floored, and within the certificate's validity.
    let gen_time = parse_generalized_time(&tst.gen_time.0)?;
    let gen_time_ms = secs_to_ms(gen_time.secs)?;
    let validity = cert.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    let within = gen_time.secs >= not_before
        && (gen_time.secs < not_after || (gen_time.secs == not_after && !gen_time.has_fraction));
    if !within {
        return Err(TsaError::OutsideValidity {
            gen_time_ms,
            not_before_ms: not_before.saturating_mul(1000),
            not_after_ms: not_after.saturating_mul(1000),
        });
    }

    let out_of_range = |v: Option<u16>| v.is_some_and(|v| !(1..=999).contains(&v));
    if tst
        .accuracy
        .as_ref()
        .is_some_and(|a| out_of_range(a.millis) || out_of_range(a.micros))
    {
        return Err(TsaError::Malformed {
            what: "TSTInfo accuracy",
            detail: "millis and micros must be 1..=999".into(),
        });
    }
    Ok((tst, gen_time_ms))
}

/// Extracts the token from a DER `TimeStampResp`, whose status must be granted (0) or
/// grantedWithMods (1). The ledger logs the token, not the response.
///
/// # Errors
///
/// [`TsaError::NotGranted`] for any other status, [`TsaError::MissingToken`] if a granted
/// response has no token, and decoding errors.
pub fn token_from_response(response_der: &[u8]) -> Result<Vec<u8>, TsaError> {
    let resp: TimeStampResp = decode_strict(response_der, "TimeStampResp")?;
    check_status(&resp.status)?;
    let token = resp.time_stamp_token.ok_or(TsaError::MissingToken)?;
    token.to_der().map_err(malformed("TimeStampToken"))
}

/// [`token_from_response`] followed by [`verify_token`].
///
/// # Errors
///
/// As [`token_from_response`] and [`verify_token`].
pub fn verify_response<A: PinnedAuthority>(
    response_der: &[u8],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    nonce: Option<&[u8]>,
) -> Result<TimeAttestation, TsaError> {
    let token = token_from_response(response_der)?;
    verify_token(&token, expected_imprint, authorities, nonce)
}

/// Verifies every token and keeps **one attestation per distinct authority**: the first valid
/// token for each, in input order (SPEC §7.2: each authority counts at most once toward `k_tsa`).
///
/// Returns the attestations, in the order their authorities first verified, and the index and
/// error of every token that failed. A valid token from an authority already counted is dropped
/// silently. Nonces aren't checked here: tokens of a logged checkpoint are verified long after
/// the requests.
#[must_use]
pub fn attestations<T: AsRef<[u8]>, A: PinnedAuthority>(
    tokens: &[T],
    expected_imprint: &[u8; 32],
    authorities: &[A],
) -> (Vec<TimeAttestation>, Vec<(usize, TsaError)>) {
    let mut out: Vec<TimeAttestation> = Vec::new();
    let mut errors = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        match verify_token(token.as_ref(), expected_imprint, authorities, None) {
            Ok(att) => {
                if !out.iter().any(|a| a.authority_index == att.authority_index) {
                    out.push(att);
                }
            }
            Err(e) => errors.push((i, e)),
        }
    }
    (out, errors)
}

fn check_status(status: &PkiStatusInfo) -> Result<(), TsaError> {
    // A DER INTEGER of at most 8 bytes, sign-extended; anything longer isn't a PKIStatus.
    let bytes = status.status.as_bytes();
    let value = if bytes.is_empty() || bytes.len() > 8 {
        i64::MIN
    } else {
        let fill = if bytes[0] & 0x80 == 0 { 0 } else { 0xff };
        let mut be = [fill; 8];
        be[8 - bytes.len()..].copy_from_slice(bytes);
        i64::from_be_bytes(be)
    };
    if value == 0 || value == 1 {
        return Ok(());
    }
    Err(TsaError::NotGranted {
        status: value,
        text: status.status_string.as_ref().map(|s| s.join("; ")),
    })
}

/// Whether a DER INTEGER equals a big-endian unsigned value.
fn same_unsigned(n: &Int, expected: &[u8]) -> bool {
    let got = n.as_bytes();
    if got.first().is_some_and(|b| b & 0x80 != 0) {
        return false; // negative
    }
    strip_zeros(got) == strip_zeros(expected)
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

/// The one certificate matching the `SignerIdentifier`, among the token's certificates and the
/// extra ones.
fn find_signer_certificate(
    signed_data: &SignedData,
    signer: &SignerInfo,
    extra: &[&[u8]],
) -> Result<Certificate, TsaError> {
    let mut candidates: Vec<Certificate> = signed_data
        .certificates
        .iter()
        .flat_map(|certs| certs.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(cert) => Some(cert.clone()),
            CertificateChoices::Other(_) => None,
        })
        .collect();
    for der in extra {
        candidates.push(decode_strict(der, "out-of-band certificate")?);
    }
    let mut found: Option<Certificate> = None;
    for cert in candidates {
        if !matches_sid(&cert, &signer.sid)? {
            continue;
        }
        match &found {
            Some(prev) if *prev != cert => return Err(TsaError::AmbiguousSigner),
            Some(_) => {}
            None => found = Some(cert),
        }
    }
    found.ok_or(TsaError::SignerCertificateNotFound)
}

fn matches_sid(cert: &Certificate, sid: &SignerIdentifier) -> Result<bool, TsaError> {
    let tbs = cert.tbs_certificate();
    Ok(match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            *tbs.issuer() == ias.issuer && *tbs.serial_number() == ias.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => tbs
            .get_extension::<SubjectKeyIdentifier>()
            .map_err(malformed("certificate subjectKeyIdentifier"))?
            .is_some_and(|(_, own)| own == *ski),
    })
}

/// One attribute's single value, or `None` if the type is absent. A repeated type or a
/// multi-valued attribute is an error.
fn single_value<'a>(
    attrs: &'a [&'a Attribute],
    oid: ObjectIdentifier,
    name: &'static str,
) -> Result<Option<&'a der::Any>, TsaError> {
    let mut it = attrs.iter().filter(|a| a.oid == oid);
    let Some(attr) = it.next() else {
        return Ok(None);
    };
    if attr.values.len() != 1 {
        return Err(TsaError::SignedAttribute(name));
    }
    Ok(attr.values.iter().next())
}

fn check_signed_attributes(
    signer: &SignerInfo,
    cert: &Certificate,
    cert_der: &[u8],
    digest: HashAlgorithm,
    tst_der: &[u8],
) -> Result<(), TsaError> {
    let attrs: Vec<&Attribute> = signer
        .signed_attrs
        .as_ref()
        .ok_or(TsaError::MissingSignedAttributes)?
        .iter()
        .collect();
    let mut seen = BTreeSet::new();
    if !attrs.iter().all(|a| seen.insert(a.oid)) {
        return Err(TsaError::SignedAttribute("an attribute type appears twice"));
    }

    // content-type = id-ct-TSTInfo (RFC 5652 §11.1).
    let content_type = single_value(
        &attrs,
        oid::CONTENT_TYPE,
        "content-type must have one value",
    )?
    .ok_or(TsaError::SignedAttribute("content-type is missing"))?;
    let content_type: ObjectIdentifier = decode_value(content_type, "content-type attribute")?;
    if content_type != oid::CT_TST_INFO {
        return Err(TsaError::SignedAttribute(
            "content-type is not id-ct-TSTInfo",
        ));
    }

    // message-digest = digest(eContent) (RFC 5652 §11.2).
    let md = single_value(
        &attrs,
        oid::MESSAGE_DIGEST,
        "message-digest must have one value",
    )?
    .ok_or(TsaError::SignedAttribute("message-digest is missing"))?;
    let md: OctetString = decode_value(md, "message-digest attribute")?;
    if md.as_bytes() != digest.digest(tst_der).as_slice() {
        return Err(TsaError::MessageDigestMismatch);
    }

    // CMSAlgorithmProtection, if present, must name the algorithms used (RFC 6211).
    if let Some(v) = single_value(
        &attrs,
        oid::CMS_ALGORITHM_PROTECTION,
        "CMSAlgorithmProtection must have one value",
    )? {
        let p: CmsAlgorithmProtection = decode_value(v, "CMSAlgorithmProtection")?;
        let consistent = same_algorithm(&p.digest_algorithm, &signer.digest_alg)
            && p.signature_algorithm
                .as_ref()
                .is_some_and(|s| same_algorithm(s, &signer.signature_algorithm))
            && p.mac_algorithm.is_none();
        if !consistent {
            return Err(TsaError::SignedAttribute(
                "CMSAlgorithmProtection doesn't match the SignerInfo",
            ));
        }
    }

    // signingCertificate (ESSCertID, SHA-1) and/or signingCertificateV2 (ESSCertIDv2): each
    // present one's first entry must identify the signer's certificate (RFC 3161 §2.4.1,
    // RFC 5035 §5.4).
    let v1 = single_value(
        &attrs,
        oid::SIGNING_CERTIFICATE,
        "signingCertificate must have one value",
    )?;
    let v2 = single_value(
        &attrs,
        oid::SIGNING_CERTIFICATE_V2,
        "signingCertificateV2 must have one value",
    )?;
    if v1.is_none() && v2.is_none() {
        return Err(TsaError::MissingSigningCertificate);
    }
    if let Some(v) = v1 {
        let sc: SigningCertificate = decode_value(v, "signingCertificate")?;
        let first = sc
            .certs
            .first()
            .ok_or(TsaError::SigningCertificateMismatch("no ESSCertID"))?;
        if first.cert_hash.as_bytes() != Sha1::digest(cert_der).as_slice() {
            return Err(TsaError::SigningCertificateMismatch("ESSCertID hash"));
        }
        check_issuer_serial(first.issuer_serial.as_ref(), cert)?;
    }
    if let Some(v) = v2 {
        let sc: SigningCertificateV2 = decode_value(v, "signingCertificateV2")?;
        let first = sc
            .certs
            .first()
            .ok_or(TsaError::SigningCertificateMismatch("no ESSCertIDv2"))?;
        let hash = match &first.hash_algorithm {
            None => HashAlgorithm::Sha256,
            Some(alg) if alg.oid == oid::SHA256 => {
                // DER omits a value equal to its DEFAULT.
                return Err(TsaError::NotCanonical(
                    "ESSCertIDv2 (explicit default SHA-256)",
                ));
            }
            Some(alg) => digest_algorithm(alg)?,
        };
        if first.cert_hash.as_bytes() != hash.digest(cert_der).as_slice() {
            return Err(TsaError::SigningCertificateMismatch("ESSCertIDv2 hash"));
        }
        check_issuer_serial(first.issuer_serial.as_ref(), cert)?;
    }
    Ok(())
}

/// `issuerSerial`, if present, must be exactly the certificate's issuer (as one directory name)
/// and serial number.
fn check_issuer_serial(is: Option<&IssuerSerial>, cert: &Certificate) -> Result<(), TsaError> {
    let Some(is) = is else { return Ok(()) };
    let tbs = cert.tbs_certificate();
    let issuer_ok =
        matches!(is.issuer.as_slice(), [GeneralName::DirectoryName(n)] if n == tbs.issuer());
    if !issuer_ok || is.serial_number != *tbs.serial_number() {
        return Err(TsaError::SigningCertificateMismatch("issuerSerial"));
    }
    Ok(())
}

/// Decodes an attribute value strictly.
fn decode_value<T>(value: &der::Any, what: &'static str) -> Result<T, TsaError>
where
    T: for<'a> der::Decode<'a, Error = der::Error> + Encode,
{
    let der = value.to_der().map_err(malformed(what))?;
    decode_strict(&der, what)
}

/// RFC 3161 §2.3: the extended key usage is exactly `id-kp-timeStamping`, critical; the key
/// usage, if present, allows `digitalSignature` or `nonRepudiation`.
fn check_certificate_profile(cert: &Certificate) -> Result<(), TsaError> {
    let tbs = cert.tbs_certificate();
    let (critical, eku) = tbs
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| TsaError::ExtendedKeyUsage("malformed or repeated"))?
        .ok_or(TsaError::ExtendedKeyUsage("missing"))?;
    if !critical {
        return Err(TsaError::ExtendedKeyUsage("not marked critical"));
    }
    if eku.0 != [oid::KP_TIME_STAMPING] {
        return Err(TsaError::ExtendedKeyUsage(
            "must be exactly id-kp-timeStamping",
        ));
    }
    if let Some((_, ku)) = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| TsaError::KeyUsage)?
        && !(ku.digital_signature() || ku.non_repudiation())
    {
        return Err(TsaError::KeyUsage);
    }
    Ok(())
}

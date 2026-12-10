//! Token and response verification.

use std::collections::BTreeSet;

use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Encode, Tag, Tagged};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier};

use crate::algorithm::{
    self, HashAlgorithm, SignatureAlgorithm, digest_algorithm, oid, same_algorithm,
};
use crate::asn1::{
    CmsAlgorithmProtection, IssuerSerial, PkiStatusInfo, SigningCertificate, SigningCertificateV2,
    TimeStampResp, TstInfo,
};
use crate::cms::{Attribute, ContentInfo, SignedData, SignerIdentifier, SignerInfo};
use crate::error::{IssuerError, TsaError, decode_strict, malformed};
use crate::limits::{
    MAX_AUTHORITIES, MAX_CERTIFICATE_LEN, MAX_EXTRA_CERTIFICATES, MAX_PINS_PER_AUTHORITY,
    MAX_RESPONSE_LEN, MAX_TOKEN_LEN, MAX_TOKENS,
};
use crate::time::{GenTime, parse_generalized_time, secs_to_ms};

/// What an authority's pins are hashes of.
///
/// Either way a pin is the SHA-256 of a DER certificate and the pins are the whole trust anchor:
/// no path is built to a root store and nothing is checked for revocation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PinKind {
    /// The authority's **signing (leaf) certificates** (D56, `rpl-tlog` genesis format 2): a
    /// token counts if the SHA-256 of the certificate its `SignerInfo` identifies is a pin.
    /// [`verify_token`], [`verify_token_with_certificates`], [`verify_response`] and
    /// [`attestations`] use this kind.
    SigningCertificate,
    /// The authority's **issuing CA certificates** (`rpl-tlog` genesis format 3): a token counts
    /// if a certificate in the token whose SHA-256 is a pin **directly** issued the certificate
    /// its `SignerInfo` identifies, as the crate documentation's "Issuing-CA pins" lists. An
    /// authority's leaf can then rotate (some authorities serve several at once) without a
    /// change to its pins.
    IssuingCa,
}

/// A timestamp authority pinned by the SHA-256 of certificates (DER): its signing certificates
/// or its issuing CAs' certificates, by [`PinKind`], which the caller passes alongside the list.
///
/// The pins are the whole trust anchor: there is no path validation to a root store and no
/// revocation checking. An authority may have up to [`MAX_PINS_PER_AUTHORITY`] pins, so a
/// rotation can be staged before the authority switches certificates; a token counts for the
/// authority if it matches **any** of them, and the authority counts **once by name** however
/// many of its pins appear ([`attestations`]). Adding a pin is, in the ledger, a `ParamChange` to
/// `P_tsa_list` (SPEC §7.2 and §7.5).
///
/// `rpl-tlog`'s genesis lists one to four pins per authority: signing certificates in format 2
/// (D56), issuing CAs in format 3.
///
/// Implemented for `(name, cert_sha256)` and `(name, Vec<cert_sha256>)` pairs; a caller with its
/// own authority type (such as `rpl-tlog`'s genesis `TimestampAuthority`) can implement it
/// directly. See [`validate_authorities`] for what a list must satisfy.
pub trait PinnedAuthority {
    /// The authority's name, as listed. Entries with the same name are one authority.
    fn name(&self) -> &str;
    /// SHA-256 of each of the authority's pinned certificates (DER): signing certificates or
    /// issuing CAs, by the [`PinKind`] the caller verifies under.
    fn cert_sha256s(&self) -> &[[u8; 32]];
}

impl<N: AsRef<str>> PinnedAuthority for (N, [u8; 32]) {
    fn name(&self) -> &str {
        self.0.as_ref()
    }

    fn cert_sha256s(&self) -> &[[u8; 32]] {
        core::slice::from_ref(&self.1)
    }
}

impl<N: AsRef<str>> PinnedAuthority for (N, Vec<[u8; 32]>) {
    fn name(&self) -> &str {
        self.0.as_ref()
    }

    fn cert_sha256s(&self) -> &[[u8; 32]] {
        &self.1
    }
}

impl<T: PinnedAuthority + ?Sized> PinnedAuthority for &T {
    fn name(&self) -> &str {
        (**self).name()
    }

    fn cert_sha256s(&self) -> &[[u8; 32]] {
        (**self).cert_sha256s()
    }
}

/// Checks an authority list: at most [`MAX_AUTHORITIES`] entries, each with at least one pin; at
/// most [`MAX_PINS_PER_AUTHORITY`] distinct pins per name (counting every entry with that name);
/// and no pin under two different names, which would let one certificate count for two
/// authorities. Every verification function calls it, whatever the [`PinKind`].
///
/// # Errors
///
/// [`TsaError::InvalidAuthorities`] naming the first violation.
pub fn validate_authorities<A: PinnedAuthority>(authorities: &[A]) -> Result<(), TsaError> {
    if authorities.len() > MAX_AUTHORITIES {
        return Err(TsaError::InvalidAuthorities(
            "more than MAX_AUTHORITIES entries",
        ));
    }
    for (i, a) in authorities.iter().enumerate() {
        if a.name().is_empty() {
            return Err(TsaError::InvalidAuthorities(
                "an authority has an empty name",
            ));
        }
        if a.cert_sha256s().is_empty() {
            return Err(TsaError::InvalidAuthorities("an authority has no pins"));
        }
        if a.cert_sha256s().len() > MAX_PINS_PER_AUTHORITY {
            return Err(TsaError::InvalidAuthorities(
                "more than MAX_PINS_PER_AUTHORITY pins",
            ));
        }
        for pin in a.cert_sha256s() {
            if authorities[..i]
                .iter()
                .any(|b| b.name() != a.name() && b.cert_sha256s().contains(pin))
            {
                return Err(TsaError::InvalidAuthorities("one pin under two names"));
            }
        }
        // Distinct pins across every entry with this name, counted at its first entry.
        if !authorities[..i].iter().any(|b| b.name() == a.name()) {
            let mut pins: Vec<&[u8; 32]> = authorities[i..]
                .iter()
                .filter(|b| b.name() == a.name())
                .flat_map(PinnedAuthority::cert_sha256s)
                .collect();
            pins.sort_unstable();
            pins.dedup();
            if pins.len() > MAX_PINS_PER_AUTHORITY {
                return Err(TsaError::InvalidAuthorities(
                    "more than MAX_PINS_PER_AUTHORITY pins for one name",
                ));
            }
        }
    }
    Ok(())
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
    /// Index of the first entry in the authority list that pins the signing certificate
    /// ([`PinKind::SigningCertificate`]) or a valid issuer of it ([`PinKind::IssuingCa`]).
    pub authority_index: usize,
    /// That authority's name: the identity [`attestations`] counts by.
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
    /// SHA-256 of the signing certificate (DER): one of the authority's pins under
    /// [`PinKind::SigningCertificate`]; under [`PinKind::IssuingCa`], the leaf a pinned CA
    /// issued.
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

/// Verifies an RFC 3161 timestamp token (a DER CMS `ContentInfo`) against an authority list
/// pinned by signing certificate ([`PinKind::SigningCertificate`]); see
/// [`verify_token_with_pin_kind`] for issuing-CA pins.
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
/// As [`verify_token`]; an extra certificate that isn't canonical DER is an error, and so are
/// more than [`MAX_EXTRA_CERTIFICATES`] of them or one longer than [`MAX_CERTIFICATE_LEN`].
pub fn verify_token_with_certificates<A: PinnedAuthority>(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    nonce: Option<&[u8]>,
    extra_certificates: &[&[u8]],
) -> Result<TimeAttestation, TsaError> {
    verify_token_with_pin_kind(
        token_der,
        expected_imprint,
        authorities,
        PinKind::SigningCertificate,
        nonce,
        extra_certificates,
    )
}

/// [`verify_token_with_certificates`], with the authorities' pins of the given [`PinKind`].
///
/// Under [`PinKind::IssuingCa`] the pinned issuer must be among the token's own
/// `certificates`: `extra_certificates` are searched for the signer's certificate only. Every
/// leaf check applies to the certificate the `SignerIdentifier` identifies, never to another
/// certificate in the token.
///
/// # Errors
///
/// As [`verify_token_with_certificates`]; under [`PinKind::IssuingCa`] also
/// [`TsaError::NoPinnedIssuer`], [`TsaError::Issuer`] and [`TsaError::AmbiguousAuthority`]
/// (instead of [`TsaError::UnpinnedCertificate`]).
pub fn verify_token_with_pin_kind<A: PinnedAuthority>(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    pin_kind: PinKind,
    nonce: Option<&[u8]>,
    extra_certificates: &[&[u8]],
) -> Result<TimeAttestation, TsaError> {
    // Limits first, before anything is decoded or allocated.
    check_len("token", token_der.len(), MAX_TOKEN_LEN)?;
    if extra_certificates.len() > MAX_EXTRA_CERTIFICATES {
        return Err(TsaError::TooMany("out-of-band certificates"));
    }
    for cert in extra_certificates {
        check_len("out-of-band certificate", cert.len(), MAX_CERTIFICATE_LEN)?;
    }
    validate_authorities(authorities)?;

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
    check_cms_shape(&signed_data)?;

    let encap = &signed_data.encap_content_info;
    if encap.econtent_type != oid::CT_TST_INFO {
        return Err(TsaError::NotTstInfo(encap.econtent_type.to_string()));
    }
    let tst_der = encap
        .econtent
        .as_ref()
        .ok_or(TsaError::MissingContent)?
        .as_bytes();

    let signer = match signed_data.signer_infos.0.as_slice() {
        [signer] => signer,
        others => return Err(TsaError::SignerCount(others.len())),
    };
    if signer.version > MAX_CMS_VERSION {
        return Err(cms_malformed("SignerInfo", "CMSVersion above v5"));
    }

    // The signer's certificate (the one the SignerIdentifier names; every leaf check below
    // applies to it and to nothing else), and the pin it counts under.
    let bag = token_certificates(&signed_data)?;
    let cert = find_signer_certificate(&bag, signer, extra_certificates)?;
    let cert_der = cert.to_der().map_err(malformed("Certificate"))?;
    let cert_sha256: [u8; 32] = Sha256::digest(&cert_der).into();
    let (authority_index, issuers) = match pin_kind {
        PinKind::SigningCertificate => {
            let index = authorities
                .iter()
                .position(|a| a.cert_sha256s().contains(&cert_sha256))
                .ok_or(TsaError::UnpinnedCertificate { cert_sha256 })?;
            (index, Vec::new())
        }
        PinKind::IssuingCa => pinned_issuers(&bag, &cert, authorities)?,
    };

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

    // TSTInfo, and genTime within the certificate's validity, and within a pinned issuer's.
    let (tst, gen_time) = check_tst_info(tst_der, expected_imprint, nonce, &cert)?;
    let gen_time_ms = secs_to_ms(gen_time.secs)?;
    check_issuer_validity(&issuers, gen_time)?;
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
/// `accuracy`, and a `genTime` within the certificate's validity. Returns it with `genTime`.
fn check_tst_info(
    tst_der: &[u8],
    expected_imprint: &[u8; 32],
    nonce: Option<&[u8]>,
    cert: &Certificate,
) -> Result<(TstInfo, GenTime), TsaError> {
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
    if tst.extensions.as_ref().is_some_and(|e| e.is_empty()) {
        // Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension.
        return Err(TsaError::Malformed {
            what: "TSTInfo",
            detail: "extensions is an empty SEQUENCE".into(),
        });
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
    if let Err((not_before_ms, not_after_ms)) = within_validity(cert, gen_time) {
        return Err(TsaError::OutsideValidity {
            gen_time_ms,
            not_before_ms,
            not_after_ms,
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
    Ok((tst, gen_time))
}

/// Whether `gen_time` lies within the certificate's validity, `notBefore` and `notAfter`
/// inclusive (a fractional `genTime` in `notAfter`'s second is after it). Otherwise the bounds,
/// in Unix milliseconds.
fn within_validity(cert: &Certificate, gen_time: GenTime) -> Result<(), (u64, u64)> {
    let validity = cert.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    let within = gen_time.secs >= not_before
        && (gen_time.secs < not_after || (gen_time.secs == not_after && !gen_time.has_fraction));
    if within {
        Ok(())
    } else {
        Err((
            not_before.saturating_mul(1000),
            not_after.saturating_mul(1000),
        ))
    }
}

/// Extracts the token from a DER `TimeStampResp`, whose status must be granted (0) or
/// grantedWithMods (1). The ledger logs the token, not the response.
///
/// # Errors
///
/// [`TsaError::TooLarge`] for a response over [`MAX_RESPONSE_LEN`] bytes,
/// [`TsaError::NotGranted`] for any other status, [`TsaError::MissingToken`] if a granted
/// response has no token, and decoding errors.
pub fn token_from_response(response_der: &[u8]) -> Result<Vec<u8>, TsaError> {
    check_len("response", response_der.len(), MAX_RESPONSE_LEN)?;
    let resp: TimeStampResp = decode_strict(response_der, "TimeStampResp")?;
    if resp
        .status
        .status_string
        .as_ref()
        .is_some_and(|s| s.is_empty())
    {
        return Err(TsaError::Malformed {
            what: "PKIStatusInfo",
            detail: "statusString is an empty SEQUENCE".into(),
        });
    }
    check_status(&resp.status)?;
    let token = resp.time_stamp_token.ok_or(TsaError::MissingToken)?;
    // A TimeStampToken is a ContentInfo: a SEQUENCE.
    if token.tag() != Tag::Sequence {
        return Err(TsaError::Malformed {
            what: "TimeStampToken",
            detail: "not a ContentInfo SEQUENCE".into(),
        });
    }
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

/// [`token_from_response`] followed by [`verify_token_with_pin_kind`] (with no extra
/// certificates): [`verify_response`] with the authorities' pins of the given [`PinKind`], for
/// a format-3 genesis's issuing-CA pins.
///
/// # Errors
///
/// As [`token_from_response`] and [`verify_token_with_pin_kind`].
pub fn verify_response_with_pin_kind<A: PinnedAuthority>(
    response_der: &[u8],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    pin_kind: PinKind,
    nonce: Option<&[u8]>,
) -> Result<TimeAttestation, TsaError> {
    let token = token_from_response(response_der)?;
    verify_token_with_pin_kind(&token, expected_imprint, authorities, pin_kind, nonce, &[])
}

/// Verifies every token and keeps **one attestation per distinct authority, by name**: the
/// first valid token for each, in input order (SPEC §7.2: each authority counts at most once
/// toward `k_tsa`). A token matching any of an authority's pins counts for that authority, and
/// entries sharing a name are one authority.
///
/// Returns the attestations, in the order their authorities first verified, and the index and
/// error of every token that failed. A valid token from an authority already counted is dropped
/// silently, but only after it is fully verified (so invalid tokens are always reported); callers
/// should bound the number of tokens, and at most [`MAX_TOKENS`] are verified (any beyond are
/// reported as [`TsaError::TooMany`]). An invalid authority list fails every token with
/// [`TsaError::InvalidAuthorities`]. Nonces aren't checked here: tokens of a logged checkpoint
/// are verified long after the requests.
///
/// Input order decides which token wins for an authority, so callers must pass a canonical
/// order; for a logged checkpoint, the tokens logged for it, in log order.
///
/// The pins are signing certificates ([`PinKind::SigningCertificate`]); see
/// [`attestations_with_pin_kind`] for issuing-CA pins.
#[must_use]
pub fn attestations<T: AsRef<[u8]>, A: PinnedAuthority>(
    tokens: &[T],
    expected_imprint: &[u8; 32],
    authorities: &[A],
) -> (Vec<TimeAttestation>, Vec<(usize, TsaError)>) {
    attestations_with_pin_kind(
        tokens,
        expected_imprint,
        authorities,
        PinKind::SigningCertificate,
    )
}

/// [`attestations`], with the authorities' pins of the given [`PinKind`]
/// ([`verify_token_with_pin_kind`] for each token, without a nonce or extra certificates).
#[must_use]
pub fn attestations_with_pin_kind<T: AsRef<[u8]>, A: PinnedAuthority>(
    tokens: &[T],
    expected_imprint: &[u8; 32],
    authorities: &[A],
    pin_kind: PinKind,
) -> (Vec<TimeAttestation>, Vec<(usize, TsaError)>) {
    let mut out: Vec<TimeAttestation> = Vec::new();
    let mut errors = Vec::new();
    if let Err(e) = validate_authorities(authorities) {
        return (out, (0..tokens.len()).map(|i| (i, e.clone())).collect());
    }
    for (i, token) in tokens.iter().enumerate() {
        if i >= MAX_TOKENS {
            errors.push((i, TsaError::TooMany("tokens")));
            continue;
        }
        match verify_token_with_pin_kind(
            token.as_ref(),
            expected_imprint,
            authorities,
            pin_kind,
            None,
            &[],
        ) {
            Ok(att) => {
                if !out.iter().any(|a| a.authority_name == att.authority_name) {
                    out.push(att);
                }
            }
            Err(e) => errors.push((i, e)),
        }
    }
    (out, errors)
}

/// `CMSVersion ::= INTEGER { v0(0), v1(1), v2(2), v3(3), v4(4), v5(5) }` (RFC 5652 §10.2.5).
const MAX_CMS_VERSION: u8 = 5;

fn cms_malformed(what: &'static str, detail: &str) -> TsaError {
    TsaError::Malformed {
        what,
        detail: detail.into(),
    }
}

/// RFC 5652 shape rules the decoder alone doesn't enforce on the fields the verifier otherwise
/// ignores: `SignedData`'s version is at most v5; every `CertificateChoices` is a `Certificate`
/// (SEQUENCE) or a constructed `[0]`..`[3]` (§10.2.2); `certificates`, `crls`, `unsignedAttrs`
/// and every attribute's values, when present, are non-empty (`SIZE (1..MAX)` for the last two;
/// an empty optional SET should be omitted). The `SignerInfo` version is checked once there is
/// exactly one.
fn check_cms_shape(sd: &SignedData) -> Result<(), TsaError> {
    if sd.version > MAX_CMS_VERSION {
        return Err(cms_malformed("SignedData", "CMSVersion above v5"));
    }
    if let Some(certs) = &sd.certificates {
        if certs.is_empty() {
            return Err(cms_malformed("SignedData", "certificates is an empty SET"));
        }
        let allowed = |t: Tag| {
            t == Tag::Sequence
                || matches!(t, Tag::ContextSpecific { constructed: true, number }
                    if number.value() <= 3)
        };
        if !certs.iter().all(|c| allowed(c.tag())) {
            return Err(cms_malformed(
                "CertificateChoices",
                "neither a Certificate nor a constructed [0]..[3]",
            ));
        }
    }
    if sd.crls.as_ref().is_some_and(|c| c.is_empty()) {
        return Err(cms_malformed("SignedData", "crls is an empty SET"));
    }
    for si in sd.signer_infos.iter() {
        if si.unsigned_attrs.as_ref().is_some_and(|u| u.is_empty()) {
            return Err(cms_malformed("SignerInfo", "unsignedAttrs is an empty SET"));
        }
        let attrs = si.signed_attrs.iter().chain(si.unsigned_attrs.iter());
        if attrs.flat_map(|a| a.iter()).any(|a| a.values.is_empty()) {
            return Err(cms_malformed("Attribute", "attrValues is an empty SET"));
        }
    }
    Ok(())
}

fn check_len(what: &'static str, len: usize, max: usize) -> Result<(), TsaError> {
    if len > max {
        return Err(TsaError::TooLarge { what, len, max });
    }
    Ok(())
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
    if expected.is_empty() {
        return false; // no value, so no match (not zero)
    }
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

/// The token's certificates: its `Certificate` choices, in the order sent (other
/// `CertificateChoices` are skipped). Every one must be canonical DER.
fn token_certificates(signed_data: &SignedData) -> Result<Vec<Certificate>, TsaError> {
    let mut out = Vec::new();
    // check_cms_shape has already limited the choices to a Certificate (SEQUENCE) or a
    // constructed [0]..[3]; only the first is used.
    for choice in signed_data.certificates.iter().flat_map(|c| c.iter()) {
        if choice.tag() == Tag::Sequence {
            let der = choice.to_der().map_err(malformed("certificate"))?;
            out.push(decode_strict(&der, "certificate")?);
        }
    }
    Ok(out)
}

/// The one certificate matching the `SignerIdentifier`, among the token's certificates and the
/// extra ones, which must be canonical DER.
fn find_signer_certificate(
    bag: &[Certificate],
    signer: &SignerInfo,
    extra: &[&[u8]],
) -> Result<Certificate, TsaError> {
    let mut extras: Vec<Certificate> = Vec::with_capacity(extra.len());
    for der in extra {
        extras.push(decode_strict(der, "out-of-band certificate")?);
    }
    let mut found: Option<Certificate> = None;
    for cert in bag.iter().chain(&extras) {
        if !matches_sid(cert, &signer.sid) {
            continue;
        }
        match &found {
            Some(prev) if prev != cert => return Err(TsaError::AmbiguousSigner),
            Some(_) => {}
            None => found = Some(cert.clone()),
        }
    }
    found.ok_or(TsaError::SignerCertificateNotFound)
}

/// Whether `cert` is the one `sid` names. A certificate whose subject key identifier extension
/// is malformed or repeated simply doesn't match by key identifier, so an unrelated chain
/// certificate can't abort the search.
fn matches_sid(cert: &Certificate, sid: &SignerIdentifier) -> bool {
    let tbs = cert.tbs_certificate();
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            *tbs.issuer() == ias.issuer && *tbs.serial_number() == ias.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => matches!(
            tbs.get_extension::<SubjectKeyIdentifier>(),
            Ok(Some((_, own))) if own.0 == *ski
        ),
    }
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
    if attrs.is_empty() {
        // SignedAttributes ::= SET SIZE (1..MAX) OF Attribute.
        return Err(TsaError::MissingSignedAttributes);
    }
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
            Some(alg) => match digest_algorithm(alg)? {
                // DER omits a value equal to its DEFAULT.
                HashAlgorithm::Sha256 => {
                    return Err(TsaError::NotCanonical(
                        "ESSCertIDv2 (explicit default SHA-256)",
                    ));
                }
                other => other,
            },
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
/// usage, if present, allows `digitalSignature` or `nonRepudiation`; and the certificate isn't a
/// CA (`basicConstraints` absent or `cA` false).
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
    match tbs.get_extension::<BasicConstraints>() {
        Err(_) => Err(TsaError::SignerBasicConstraints("malformed or repeated")),
        Ok(Some((_, bc))) if bc.ca => Err(TsaError::SignerBasicConstraints("has cA true")),
        Ok(_) => Ok(()),
    }
}

/// Under [`PinKind::IssuingCa`]: the certificates in the token (`bag`) whose SHA-256 is a pin and
/// that validly issued `leaf`, and the index of the first authority entry pinning one of them.
///
/// Each pinned certificate must, without reference to any other certificate in the token: have
/// `leaf`'s issuer as its subject (DER); be a CA (`basicConstraints` present with `cA` true,
/// and `keyCertSign` in its key usage if it has one); allow timestamping if it has an extended
/// key usage (`id-kp-timeStamping` or `anyExtendedKeyUsage`); have a key D51 allows; and verify `leaf`'s
/// signature (`tbsCertificate`) with an allowed algorithm. `genTime` is checked against its
/// validity later ([`check_issuer_validity`]). Nothing beyond one level is built: `leaf` must be
/// issued directly by a pinned certificate.
///
/// # Errors
///
/// [`TsaError::NoPinnedIssuer`] if the token carries no pinned certificate,
/// [`TsaError::Issuer`] for the first pinned certificate that fails if none passes, and
/// [`TsaError::AmbiguousAuthority`] if the ones that pass are pinned under two different names.
fn pinned_issuers<A: PinnedAuthority>(
    bag: &[Certificate],
    leaf: &Certificate,
    authorities: &[A],
) -> Result<(usize, Vec<Certificate>), TsaError> {
    let is_pin = |h: &[u8; 32]| authorities.iter().any(|a| a.cert_sha256s().contains(h));
    let mut first_error: Option<TsaError> = None;
    let mut valid: Vec<(Certificate, [u8; 32])> = Vec::new();
    let mut checked: Vec<[u8; 32]> = Vec::new();
    for candidate in bag {
        let der = candidate.to_der().map_err(malformed("certificate"))?;
        let cert_sha256: [u8; 32] = Sha256::digest(&der).into();
        // A pinned certificate repeated in the token is checked once (at most one signature
        // verification per distinct pinned certificate).
        if !is_pin(&cert_sha256) || checked.contains(&cert_sha256) {
            continue;
        }
        checked.push(cert_sha256);
        match check_issuer(candidate, leaf) {
            Ok(()) => valid.push((candidate.clone(), cert_sha256)),
            Err(error) => {
                first_error.get_or_insert(TsaError::Issuer { cert_sha256, error });
            }
        }
    }
    if valid.is_empty() {
        return Err(first_error.unwrap_or(TsaError::NoPinnedIssuer));
    }
    // The first entry pinning any valid issuer; every valid issuer must be pinned under its name.
    let index = authorities
        .iter()
        .position(|a| valid.iter().any(|(_, h)| a.cert_sha256s().contains(h)))
        .ok_or(TsaError::NoPinnedIssuer)?;
    let name = authorities[index].name();
    let one_authority = valid.iter().all(|(_, h)| {
        authorities
            .iter()
            .filter(|a| a.cert_sha256s().contains(h))
            .all(|a| a.name() == name)
    });
    if !one_authority {
        return Err(TsaError::AmbiguousAuthority);
    }
    Ok((index, valid.into_iter().map(|(c, _)| c).collect()))
}

/// Whether `issuer` validly issued `leaf`, but for validity at `genTime` (see
/// [`pinned_issuers`]).
fn check_issuer(issuer: &Certificate, leaf: &Certificate) -> Result<(), IssuerError> {
    let tbs = issuer.tbs_certificate();
    let same_name = match (
        tbs.subject().to_der(),
        leaf.tbs_certificate().issuer().to_der(),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same_name {
        return Err(IssuerError::SubjectMismatch);
    }
    match tbs.get_extension::<BasicConstraints>() {
        Err(_) => return Err(IssuerError::NotCa("malformed or repeated")),
        Ok(None) => return Err(IssuerError::NotCa("absent")),
        Ok(Some((_, bc))) if !bc.ca => return Err(IssuerError::NotCa("has cA false")),
        Ok(Some(_)) => {}
    }
    match tbs.get_extension::<KeyUsage>() {
        Err(_) => return Err(IssuerError::KeyUsage),
        Ok(Some((_, ku))) if !ku.key_cert_sign() => return Err(IssuerError::KeyUsage),
        Ok(_) => {}
    }
    // Defence in depth: a CA whose extended key usage is present must allow timestamping (or any
    // purpose). Absent, or of either criticality, it is accepted.
    match tbs.get_extension::<ExtendedKeyUsage>() {
        Err(_) => return Err(IssuerError::ExtendedKeyUsage("is malformed or repeated")),
        Ok(Some((_, eku)))
            if !eku
                .0
                .iter()
                .any(|o| *o == oid::KP_TIME_STAMPING || *o == oid::ANY_EXTENDED_KEY_USAGE) =>
        {
            return Err(IssuerError::ExtendedKeyUsage(
                "has neither id-kp-timeStamping nor anyExtendedKeyUsage",
            ));
        }
        Ok(_) => {}
    }
    let key = algorithm::signer_key(tbs.subject_public_key_info()).map_err(|e| match e {
        TsaError::Disallowed(d) => IssuerError::Key(d),
        other => IssuerError::MalformedKey(other.to_string()),
    })?;
    // X.509: the outer signatureAlgorithm must equal tbsCertificate.signature.
    let sig_alg = leaf.signature_algorithm();
    if sig_alg != leaf.tbs_certificate().signature() {
        return Err(IssuerError::SignatureAlgorithm(sig_alg.oid.to_string()));
    }
    let alg = algorithm::certificate_signature_algorithm(&key, sig_alg)
        .ok_or_else(|| IssuerError::SignatureAlgorithm(sig_alg.oid.to_string()))?;
    let signature = leaf
        .signature()
        .as_bytes()
        .ok_or(IssuerError::BadSignature)?;
    // Strict decoding made the whole certificate re-encode to the bytes sent, so this is the
    // tbsCertificate as signed.
    let tbs_der = leaf
        .tbs_certificate()
        .to_der()
        .map_err(|_| IssuerError::BadSignature)?;
    algorithm::verify_signature(&key, alg, &tbs_der, signature)
        .map_err(|_| IssuerError::BadSignature)
}

/// `genTime` within a pinned issuer's validity: at least one of `issuers` (all pinned under one
/// authority, [`pinned_issuers`]) must be valid then. Nothing to check if `issuers` is empty
/// ([`PinKind::SigningCertificate`]).
fn check_issuer_validity(issuers: &[Certificate], gen_time: GenTime) -> Result<(), TsaError> {
    let mut first_error = None;
    for issuer in issuers {
        match within_validity(issuer, gen_time) {
            Ok(()) => return Ok(()),
            Err((not_before_ms, not_after_ms)) => {
                let der = issuer.to_der().map_err(malformed("certificate"))?;
                first_error.get_or_insert(TsaError::Issuer {
                    cert_sha256: Sha256::digest(&der).into(),
                    error: IssuerError::OutsideValidity {
                        gen_time_ms: secs_to_ms(gen_time.secs)?,
                        not_before_ms,
                        not_after_ms,
                    },
                });
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

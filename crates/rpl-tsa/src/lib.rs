//! # rpl-tsa
//!
//! Verification of RFC 3161 timestamp tokens over transparency-log checkpoints, for the Research
//! Provenance Ledger's timestamp-authority phase (SPEC §7.2, D48): before partner witnesses
//! exist, a checkpoint's time comes from tokens by at least `P_k_tsa` distinct authorities in
//! `P_tsa_list`.
//!
//! The crate is sans-I/O and transport-free: it builds requests and verifies responses and
//! tokens, and never touches the network. It builds for native and `wasm32` targets.
//!
//! ## What a token attests
//!
//! A token's `messageImprint` is the SHA-256 of the **canonical checkpoint text**
//! `<origin>\n<size>\n<base64(root)>\n` ([`checkpoint_text`], [`checkpoint_imprint`]): the first
//! three lines of the checkpoint note, without extension lines or signatures.
//! [`TimeStampRequest::for_checkpoint`] builds the request.
//!
//! ## Trust
//!
//! An authority is **pinned by the SHA-256 of certificates** (DER), as the genesis lists it
//! ([`PinnedAuthority`]), of one of two kinds ([`PinKind`]): its **issuing CAs**
//! ([`PinKind::IssuingCa`], `rpl-tlog`'s genesis format 3), or its **signing certificates**
//! ([`PinKind::SigningCertificate`], D56, genesis format 2, and the kind of [`verify_token`],
//! [`verify_token_with_certificates`], [`verify_response`] and [`attestations`]). The pins are
//! the whole trust anchor: there is **no path validation** to a root store and **no revocation
//! checking**. An authority may have up to [`limits::MAX_PINS_PER_AUTHORITY`] pins (so a
//! rotation can be staged), counts once by name, and no pin may appear under two names
//! ([`validate_authorities`]). When an authority moves to a certificate that isn't pinned, its
//! tokens stop verifying until a pin is added (in the ledger, by a `ParamChange` to `P_tsa_list`,
//! SPEC §7.5). Signing certificates rotate often (one public authority serves several leaves at
//! once and replaces them within a year); issuing CAs last a decade or more, which is why
//! format 3 pins them.
//!
//! ## Issuing-CA pins
//!
//! Under [`PinKind::IssuingCa`] ([`verify_token_with_pin_kind`],
//! [`verify_response_with_pin_kind`], [`attestations_with_pin_kind`]) a token counts for
//! authority `A` iff, besides every check below:
//!
//! - the **signer's certificate `S`** (the one the `SignerInfo`'s `sid` identifies, step 3) is a
//!   timestamping leaf: its extended key usage is present, critical and exactly
//!   `id-kp-timeStamping`; it isn't a CA; its key is RSA-3072 or larger, or P-384; and `genTime`
//!   is within its validity (steps 4, 7 and 9, which apply whatever the pin kind);
//! - the token's own `certificates` carry an **issuer `I`** whose SHA-256 is one of `A`'s pins,
//!   where `I`'s subject equals `S`'s issuer (DER); `I` is a CA (`basicConstraints` present with
//!   `cA` true, and `keyCertSign` in its key usage if it has one); `I`'s extended key usage, if
//!   it has one (of either criticality), contains `id-kp-timeStamping` or `anyExtendedKeyUsage`
//!   (defence in depth: an operator can't pin a CA meant for something else, such as a
//!   `serverAuth`-only CA); `I`'s key is RSA-3072 or larger, or P-384; `genTime` is within `I`'s
//!   validity; and **`S`'s signature verifies under
//!   `I`'s key** with `sha256`/`sha384`/`sha512WithRSAEncryption` (RSA) or `ecdsa-with-SHA384`
//!   (P-384), `S`'s `signatureAlgorithm` equal to its `tbsCertificate.signature`. Nothing else is
//!   accepted (no listed authority's CA signs with RSA-PSS).
//!
//! No path is built beyond that one level: `S` must be issued **directly** by a pinned CA, and
//! nothing above `I` is looked at. Every leaf constraint applies to `S` and nothing else; another
//! certificate in the token that would pass them changes nothing (the lesson of
//! CVE-2026-39984). If valid issuers in one token are pinned under two different names, the token
//! counts for neither ([`TsaError::AmbiguousAuthority`]); one pin under two names is refused by
//! [`validate_authorities`] already. Out-of-band certificates
//! ([`verify_token_with_pin_kind`]'s `extra_certificates`) are searched for `S` only, never for
//! `I`, so a logged token is self-contained.
//!
//! Tokens are classical signatures. D51 allows only RSA with a modulus of at least 3072 bits
//! (PKCS#1 v1.5 or PSS) with SHA-256, SHA-384 or SHA-512, and ECDSA on P-384 with SHA-384 or
//! SHA-512; every token is logged in the composite-signed log, so a token forged after a
//! classical break contradicts the logged one (SPEC §21). RSA keys must be `rsaEncryption` keys
//! of at most [`MAX_RSA_BITS`] bits (an `id-RSASSA-PSS` key is rejected; such a key may still
//! sign with PSS).
//!
//! ## Limits
//!
//! Inputs are bounded before they are decoded, and every SET OF and SEQUENCE OF while it is
//! decoded; nothing with an untrusted element count is sorted ([`limits`]).
//!
//! ## What [`verify_token`] checks
//!
//! 1. **Strict DER.** The `ContentInfo`, `SignedData`, every certificate, `TSTInfo`, the signed
//!    attributes it reads, the RSA-PSS parameters and the ECDSA signature value decode completely
//!    (no trailing bytes) and re-encode to the same bytes, so non-canonical forms (an encoded
//!    DEFAULT, a SET OF out of order) are rejected. Two exceptions, both seen in real public tokens and neither covering signed
//!    bytes an attacker could change unnoticed: the `certificates` SET may be in any order (most
//!    authorities send chain order), and a `TSTInfo` extension may encode `critical` FALSE
//!    explicitly (the `TSTInfo` is signed as transmitted).
//! 2. **CMS shape.** The content type is `id-signedData`, the encapsulated content type is
//!    `id-ct-TSTInfo`, the content is present, and there is exactly one `SignerInfo`.
//! 3. **The signer's certificate** matches the `SignerIdentifier` (issuer and serial number, or
//!    subject key identifier), among the token's certificates and any supplied out of band, and
//!    its SHA-256 equals one of an authority's pins ([`PinKind::SigningCertificate`]), or a
//!    pinned CA in the token issued it ([`PinKind::IssuingCa`], above).
//! 4. **Algorithms (D51):** the key, the `digestAlgorithm` and the signature algorithm are
//!    allowed and consistent (a signature algorithm that names a digest must name the
//!    `digestAlgorithm`).
//! 5. **Signed attributes** are present, with no type repeated: `content-type` is
//!    `id-ct-TSTInfo`; `message-digest` is the digest of the `TSTInfo`; `signingCertificate`
//!    (`ESSCertID`, SHA-1) and/or `signingCertificateV2` (`ESSCertIDv2`, default SHA-256), at
//!    least one present, each identifying the certificate by hash (and by issuer and serial, if
//!    given); `CMSAlgorithmProtection`, if present, names the algorithms used.
//! 6. **The signature** verifies over the DER of the signed attributes as a SET OF
//!    (RFC 5652 §5.4).
//! 7. **The certificate profile** (RFC 3161 §2.3): the extended key usage is exactly
//!    `id-kp-timeStamping`, marked critical; the key usage, if present, allows
//!    `digitalSignature` or `nonRepudiation`; it isn't a CA (`basicConstraints` absent or `cA`
//!    false; since v0.1.2).
//! 8. **`TSTInfo`:** version 1; `messageImprint` is SHA-256 and equals the expected digest; the
//!    nonce matches, if the caller gave one; no critical extensions.
//! 9. **`genTime`** is a DER `GeneralizedTime` (fractional seconds allowed), from 1970 on, and
//!    within the certificate's validity (and, under [`PinKind::IssuingCa`], a pinned issuer's);
//!    it is floored to whole seconds and returned in Unix milliseconds (SPEC §7.2 Granularity).
//!
//! The policy, serial number, accuracy and `tsa` name are recorded in the [`TimeAttestation`]
//! but not checked against anything.
//!
//! ## Counting authorities
//!
//! [`attestations`] verifies a checkpoint's tokens and keeps the first valid one per authority
//! name, so each authority counts at most once toward `k_tsa`. Which token is first depends on
//! input order: `rpl-tlog` must pass the tokens **logged** for the checkpoint, in log order.
//! Public authorities are stateless, so anyone can fetch a later token over an old checkpoint;
//! tokens supplied out of band must never decide `T_ckpt`, `T_late` or O9a. The `k_tsa` threshold, the median
//! `T_ckpt` and the latest `T_late` belong to `rpl-tlog`.
//!
//! **Status: v0.1.2** (v0.1.2 adds issuing-CA pins, [`PinKind`], and refuses a CA as the
//! signer; v0.1.1 adds [`VERSION`]). `rpl-tlog` counts a seal's tokens with
//! [`attestations_with_pin_kind`], over the tokens of the seal's seal record in their logged
//! order (D57), and its sequencer checks every token with [`verify_token_with_pin_kind`] before
//! appending one, each under the pin kind of the log's genesis format.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod algorithm;
mod asn1;
mod cms;
mod error;
pub mod limits;
mod request;
mod time;
mod verify;

pub use algorithm::{HashAlgorithm, MAX_RSA_BITS, MIN_RSA_BITS, SignatureAlgorithm};
pub use error::{Disallowed, IssuerError, TsaError};
pub use request::{TimeStampRequest, checkpoint_imprint, checkpoint_text};
pub use verify::{
    Accuracy, PinKind, PinnedAuthority, TimeAttestation, attestations, attestations_with_pin_kind,
    token_from_response, validate_authorities, verify_response, verify_response_with_pin_kind,
    verify_token, verify_token_with_certificates, verify_token_with_pin_kind,
};

/// This crate's version (`CARGO_PKG_VERSION`). A verdict on a token can change between versions
/// (a stricter check), so anything that caches verdicts records the version that reached them:
/// `rpl-tlog`'s saved seal-scan state does, and is not resumed under another.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

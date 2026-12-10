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
//! An authority is **pinned by the SHA-256 of its signing certificate** (DER), as the genesis
//! lists it ([`PinnedAuthority`]). The pin is the whole trust anchor: there is **no path
//! validation** to a root store and **no revocation checking**. When an authority rotates its
//! certificate, its tokens stop verifying until the pin changes (in the ledger, by a
//! `ParamChange` to `P_tsa_list`, SPEC §7.5).
//!
//! Tokens are classical signatures. D51 allows only RSA with a modulus of at least 3072 bits
//! (PKCS#1 v1.5 or PSS) with SHA-256, SHA-384 or SHA-512, and ECDSA on P-384 with SHA-384 or
//! SHA-512; every token is logged in the composite-signed log, so a token forged after a
//! classical break contradicts the logged one (SPEC §21).
//!
//! ## What [`verify_token`] checks
//!
//! 1. **Strict DER.** The `ContentInfo`, `SignedData`, `TSTInfo`, the signed attributes it reads
//!    and any out-of-band certificate decode completely (no trailing bytes) and re-encode to the
//!    same bytes, so non-canonical forms (an encoded DEFAULT, an unsorted signed-attribute SET)
//!    are rejected. Two exceptions, both seen in real public tokens and neither covering signed
//!    bytes an attacker could change unnoticed: the `certificates` SET may be in any order (most
//!    authorities send chain order), and a `TSTInfo` extension may encode `critical` FALSE
//!    explicitly (the `TSTInfo` is signed as transmitted).
//! 2. **CMS shape.** The content type is `id-signedData`, the encapsulated content type is
//!    `id-ct-TSTInfo`, the content is present, and there is exactly one `SignerInfo`.
//! 3. **The signer's certificate** matches the `SignerIdentifier` (issuer and serial number, or
//!    subject key identifier), among the token's certificates and any supplied out of band, and
//!    its SHA-256 equals one authority's pin.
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
//!    `digitalSignature` or `nonRepudiation`.
//! 8. **`TSTInfo`:** version 1; `messageImprint` is SHA-256 and equals the expected digest; the
//!    nonce matches, if the caller gave one; no critical extensions.
//! 9. **`genTime`** is a DER `GeneralizedTime` (fractional seconds allowed), from 1970 on, and
//!    within the certificate's validity; it is floored to whole seconds and returned in Unix
//!    milliseconds (SPEC §7.2 Granularity).
//!
//! The policy, serial number, accuracy and `tsa` name are recorded in the [`TimeAttestation`]
//! but not checked against anything.
//!
//! ## Counting authorities
//!
//! [`attestations`] verifies a checkpoint's tokens and keeps the first valid one per authority,
//! so each authority counts at most once toward `k_tsa`. The `k_tsa` threshold, the median
//! `T_ckpt` and the latest `T_late` belong to `rpl-tlog`.
//!
//! **Status: v0.1.0.** Not yet wired into `rpl-tlog`'s checkpoint verification.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod algorithm;
mod asn1;
mod error;
mod request;
mod time;
mod verify;

pub use algorithm::{HashAlgorithm, MIN_RSA_BITS, SignatureAlgorithm};
pub use error::{Disallowed, TsaError};
pub use request::{TimeStampRequest, checkpoint_imprint, checkpoint_text};
pub use verify::{
    Accuracy, PinnedAuthority, TimeAttestation, attestations, token_from_response, verify_response,
    verify_token, verify_token_with_certificates,
};

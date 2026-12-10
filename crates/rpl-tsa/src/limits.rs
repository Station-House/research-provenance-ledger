//! Limits on untrusted input: generous, but finite.
//!
//! Every byte length is checked before any decoding, and every SET OF or SEQUENCE OF in a token
//! or response is bounded while it's decoded, so a hostile input costs at most a fixed, small
//! amount of memory and work (a Cloudflare Worker has 128 MiB). The real public tokens in
//! `tests/fixtures/public` are 4.2–7.6 KiB with at most 4 certificates and 6 signed attributes.
//!
//! Inside a certificate (and a `TSTInfo`'s `tsa` name), `x509-cert` decodes distinguished names,
//! whose relative distinguished names are SETs it sorts while decoding; those sorts are bounded by
//! [`MAX_CERTIFICATE_LEN`] and [`MAX_TOKEN_LEN`].

/// The longest token (`ContentInfo`) accepted, in bytes: `rpl-tlog`'s largest log entry
/// (`MAX_ENTRY_LEN`), since every token is logged as an entry.
pub const MAX_TOKEN_LEN: usize = 65_535;

/// The longest `TimeStampResp` accepted, in bytes: a maximal token plus 4 KiB of status.
pub const MAX_RESPONSE_LEN: usize = MAX_TOKEN_LEN + 4_096;

/// The longest certificate supplied out of band, in bytes.
pub const MAX_CERTIFICATE_LEN: usize = 16_384;

/// The most certificates supplied out of band.
pub const MAX_EXTRA_CERTIFICATES: usize = 16;

/// The most `CertificateChoices` in a token's `certificates`.
pub const MAX_CERTIFICATES: usize = 16;

/// The most revocation entries in a token's `crls` (which are ignored).
pub const MAX_CRLS: usize = 16;

/// The most `SignerInfo`s decoded (exactly one is accepted).
pub const MAX_SIGNER_INFOS: usize = 4;

/// The most `digestAlgorithms`.
pub const MAX_DIGEST_ALGORITHMS: usize = 4;

/// The most signed (or unsigned) attributes in a `SignerInfo`.
pub const MAX_ATTRIBUTES: usize = 32;

/// The most values in one attribute (the attributes read must have exactly one).
pub const MAX_ATTRIBUTE_VALUES: usize = 4;

/// The most `ESSCertID`s, or policies, in a `signingCertificate(V2)` attribute.
pub const MAX_ESS_CERT_IDS: usize = 16;

/// The most `TSTInfo` extensions.
pub const MAX_TST_EXTENSIONS: usize = 16;

/// The most `statusString` entries in a `TimeStampResp`.
pub const MAX_STATUS_STRINGS: usize = 16;

/// The most pinned certificates per authority (several allow for certificate rotation).
pub const MAX_PINS_PER_AUTHORITY: usize = 4;

/// The most authorities in a list.
pub const MAX_AUTHORITIES: usize = 64;

/// The most tokens [`crate::attestations`] verifies; any beyond are reported as
/// [`crate::TsaError::TooMany`] without being verified.
pub const MAX_TOKENS: usize = 256;

# Changelog

## 0.1.1 (2026-12-10)

**Additive.**

- `VERSION`: this crate's version. `rpl-tlog`'s saved seal-scan state records it (with its own),
  so that a scan is never resumed from verdicts a different token verifier reached.

## 0.1.0 (2026-12-09)

First release: RFC 3161 timestamp-token verification for the timestamp-authority phase
(SPEC §7.2, D48), with the D51 algorithm floor.

- `TimeStampRequest::for_checkpoint`: the DER `TimeStampReq` over the SHA-256 of the canonical
  checkpoint text (`checkpoint_text`, `checkpoint_imprint`), with `certReq` and an optional
  16-byte nonce.
- `verify_token` and `verify_token_with_certificates`: strict-DER CMS `SignedData` with one
  `SignerInfo`, the signer's certificate pinned by SHA-256, D51 algorithms (RSA-3072+ PKCS#1
  v1.5 or PSS with SHA-2; ECDSA P-384 with SHA-384 or SHA-512), signed attributes
  (`content-type`, `message-digest`, `signingCertificate` or `signingCertificateV2`,
  `CMSAlgorithmProtection` if present), the signature, the certificate's critical
  timeStamping-only extended key usage and key usage, the `TSTInfo` (version, SHA-256 imprint,
  nonce, no critical extensions), and `genTime` floored to whole seconds within the
  certificate's validity.
- `token_from_response` and `verify_response`: `TimeStampResp` with status granted or
  grantedWithMods.
- `attestations`: one `TimeAttestation` per distinct authority (the first valid token for each),
  plus the failures.
- Fixtures: TEST-ONLY OpenSSL authorities with their regeneration script, and tokens from eleven
  real public authorities with their D51 status.

Review fix round 1 (before release): authorities may carry up to 4 pins and count once by name
(`validate_authorities`); input limits (`limits`); explicit DEFAULTs in `RSASSA-PSS-params`
rejected; local CMS structures instead of the `cms` release candidate; malformed key identifiers
on other certificates no longer abort the signer search; a granted response's token must be a
`SEQUENCE`; an empty expected nonce matches nothing. Confirmation minors: CMS versions above v5,
`CertificateChoices` other than a `Certificate` or a constructed `[0]`..`[3]`, empty authority
names, and empty `certificates`, `crls`, `unsignedAttrs` or attribute-value SETs are rejected.

Not yet wired into `rpl-tlog`'s checkpoint verification.

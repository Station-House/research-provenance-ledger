# Changelog

## 0.1.2 (2026-12-10)

**Additive API; one stricter verdict.**

- **Issuing-CA pins** (the D56 amendment, `rpl-tlog` genesis format 3): `PinKind`
  (`SigningCertificate`, `IssuingCa`), `verify_token_with_pin_kind`,
  `verify_response_with_pin_kind` (`token_from_response` and then `verify_token_with_pin_kind`,
  so no caller mistakes `verify_response` for a format-3 helper) and
  `attestations_with_pin_kind`. Under `PinKind::IssuingCa` a token counts for an authority iff a
  certificate in the token pinned by it directly issued the signer's certificate: its subject is
  the signer's issuer, it is a CA (`keyCertSign` if it has a key usage), its extended key usage,
  if it has one, contains `id-kp-timeStamping` or `anyExtendedKeyUsage` (of either criticality;
  defence in depth against pinning a CA meant for something else, such as a `serverAuth`-only
  CA: `IssuerError::ExtendedKeyUsage`), its key meets D51, `genTime` is in its validity, and
  the signer's certificate signature verifies under it with
  `sha256`/`sha384`/`sha512WithRSAEncryption` or `ecdsa-with-SHA384`. One level only; offline;
  the issuer must be in the token. New errors: `NoPinnedIssuer`, `Issuer { cert_sha256, error:
  IssuerError }`, `AmbiguousAuthority` (valid issuers pinned under two names: the token counts
  for neither). The existing functions keep signing-certificate pins.
- **Stricter, whatever the pin kind:** the signer's certificate must not be a CA
  (`basicConstraints` absent or `cA` false; a malformed or repeated extension is refused):
  `SignerBasicConstraints`. No real authority's leaf is a CA. Verdicts can change, so
  `VERSION` changes and `rpl-tlog`'s saved scan states from 0.1.1 aren't resumed.
- Decisions on the build's open questions (the orchestrator's choices, 2026-12-10):
  - the issuer's extended key usage is checked as above; neither `pathLenConstraint` (two of the
    six D61 CAs, Certum's and Microsoft's, carry none, and one pinned level makes it vacuous)
    nor the authority/subject key identifiers (a path-building hint; the signature under the
    pinned CA's key decides) are required;
  - `verify_response_with_pin_kind` is added (above);
  - no RSA-PSS for certificate signatures: none of the six D61 CAs uses it; a CA that needs it
    needs a decision first;
  - **planned for the next breaking release (0.2.0):** `TimeAttestation` becomes
    `#[non_exhaustive]` and records the SHA-256 of the pinned CA that matched (valid at
    `genTime`) beside the leaf's `cert_sha256`, for CA-rotation telemetry before a retired pin
    is pruned. Adding the field now would break the struct.
- Fixtures: TEST-ONLY issuing-CA chains (`tests/fixtures/chain`, P-384 and RSA-3072, with their
  negative cases and `gen.sh`; among them an expired re-issue of the P-384 CA and CAs with a
  `serverAuth`, an `anyExtendedKeyUsage` and a `serverAuth`-and-`timeStamping` EKU), and one
  real token per D61 authority fetched later on 2026-12-10 (`tests/fixtures/samples`), with two
  more of Microsoft's per-HSM leaves; all verify under the six issuing-CA pins, whose CAs each
  carry a non-critical `timeStamping` EKU.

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

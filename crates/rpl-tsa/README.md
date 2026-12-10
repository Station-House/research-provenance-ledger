# rpl-tsa

Verification of **RFC 3161 timestamp tokens** over transparency-log checkpoints, for the Research
Provenance Ledger's timestamp-authority phase (SPEC §7.2, D48). Before partner witnesses exist,
a checkpoint's time comes from tokens by at least `P_k_tsa` distinct authorities in
`P_tsa_list`; this crate builds the requests, verifies the tokens, and counts each authority at
most once.

It is sans-I/O (no network, no clock, no randomness), `unsafe_code = forbid`, and builds for
`wasm32-unknown-unknown`. Minimum Rust version: 1.88 (checked: the crate builds and its tests
pass on 1.88.0).

## Trust model

- **A token attests the SHA-256 of the canonical checkpoint text** `<origin>\n<size>\n<base64(root)>\n`:
  the first three lines of the checkpoint note, without extension lines or signatures
  (`checkpoint_text`, `checkpoint_imprint`).
- **Authorities are pinned by the SHA-256 of certificates** (DER), as the genesis lists them,
  of one of two kinds (`PinKind`): their **issuing CAs** (`PinKind::IssuingCa`, `rpl-tlog`'s
  genesis format 3) or their **signing certificates** (`PinKind::SigningCertificate`, D56,
  genesis format 2; the kind `verify_token`, `verify_response` and `attestations` use). The pins
  are the trust anchor: there is **no path validation** to a root store and **no revocation
  checking**. An authority may carry up to 4 pins, so a rotation can be staged; a token counts
  for it if it matches any of them, and the authority counts **once, by name**. No pin may
  appear under two names (`validate_authorities`). When an authority moves to a certificate
  that isn't pinned, its tokens stop verifying until a pin is added, which in the ledger is a
  `ParamChange` to `P_tsa_list` (SPEC §7.5). Signing certificates rotate often (see the fixtures
  table: one public signing certificate is valid for six weeks, and Microsoft serves several
  per-HSM leaves at once), so the ledger pins issuing CAs.
- **Issuing-CA pins** (accepted practice: RFC 3161 §2.3 with chain validation, as Sigstore's
  timestamp verification does, cut to one pinned level). A token counts for an authority iff
  every other check passes and: the certificate the `SignerInfo` identifies (`S`) is a
  timestamping leaf (critical EKU of exactly `id-kp-timeStamping`, not a CA, RSA-3072+ or P-384,
  `genTime` in its validity); and the token's own certificates carry a CA certificate `I`
  pinned by the authority, with `I`'s subject equal to `S`'s issuer, `cA` true (and
  `keyCertSign` if it has a key usage), `id-kp-timeStamping` or `anyExtendedKeyUsage` in its
  extended key usage if it has one, an RSA-3072+ or P-384 key, `genTime` in its validity,
  and `S`'s signature verifying under `I`'s key with `sha256`/`sha384`/`sha512WithRSAEncryption`
  or `ecdsa-with-SHA384`. `S` must be issued directly by `I`. Every leaf constraint applies to
  `S`, never to another certificate in the token (the lesson of CVE-2026-39984). A token whose
  valid issuers are pinned under two names counts for neither (`AmbiguousAuthority`).
- **Algorithms (D51):** RSA with a modulus of at least 3072 bits (PKCS#1 v1.5 or PSS) with
  SHA-256, SHA-384 or SHA-512, or ECDSA P-384 with SHA-384 or SHA-512. Everything else
  (RSA-2048, P-256, SHA-1, Ed25519, …) is a `Disallowed` error naming what was found. RSA keys
  must be `rsaEncryption` keys of at most 8192 bits (an `id-RSASSA-PSS` key is rejected; an
  `rsaEncryption` key may sign with PSS). These are
  classical signatures; every token is logged in the composite-signed log, so a token forged
  after a classical break contradicts the logged one (SPEC §21).

## API

```rust,ignore
// Request (send with Content-Type: application/timestamp-query).
let req: Vec<u8> = TimeStampRequest::for_checkpoint(origin, size, &root, Some(nonce));

// Response → token (the ledger logs the token, not the response).
let token: Vec<u8> = token_from_response(&response_der)?;

// One token, under issuing-CA pins (or `verify_token` for signing-certificate pins).
let att: TimeAttestation = verify_token_with_pin_kind(
    &token,
    &checkpoint_imprint(origin, size, &root),
    &authorities,
    PinKind::IssuingCa,
    Some(&nonce),
    &[],
)?;

// A checkpoint's tokens: one attestation per distinct authority, plus the failures.
let (atts, errors) = attestations_with_pin_kind(&tokens, &imprint, &authorities, PinKind::IssuingCa);
```

`authorities` is any slice of `PinnedAuthority` (implemented for `(name, [u8; 32])` and
`(name, Vec<[u8; 32]>)`).
`TimeAttestation` carries the authority's index and name, `gen_time_ms` (`genTime` floored to
whole seconds, in Unix milliseconds), the serial number, policy, signature algorithm and key
size, certificate hash, and the recorded-but-unchecked accuracy, `tsa` name, nonce and ordering.
`verify_response_with_pin_kind` is `token_from_response` followed by `verify_token_with_pin_kind`
(`verify_response` keeps signing-certificate pins). `verify_token_with_certificates` accepts the signer's certificate out of band, for tokens issued
without `certReq` (under issuing-CA pins the pinned CA must still be in the token).

The full verification checklist is in the crate documentation (`src/lib.rs`).

`attestations` keeps the first valid token per authority **in input order**, so the caller
decides which token wins. For a logged checkpoint that must be the tokens logged for it, in log
order: public authorities are stateless, so anyone can fetch a later token over an old
checkpoint, and tokens supplied out of band must never decide `T_ckpt`, `T_late` or O9a.

## Limits

Every input is bounded before it is decoded (`rpl_tsa::limits`): a token at most 65 535 bytes
(`rpl-tlog`'s largest log entry), a response at most 4 KiB more, out-of-band certificates at most
16 of 16 KiB each, at most 64 authorities with 4 pins each, and at most 256 tokens per
`attestations` call. Every SET OF and SEQUENCE OF is bounded while it is decoded (16
certificates, 4 `SignerInfo`s, 32 attributes, …), and no SET OF is sorted: each is checked to be
in DER order in one pass. The real public tokens are 4.2–7.6 KiB.

## Strict DER, and its two exceptions

Every structure is decoded completely (trailing bytes are an error) and re-encoded, and the
re-encoding must equal the input. Two deviations from DER appear in real public tokens and are
tolerated, because neither lets anyone change signed bytes unnoticed:

- the `SignedData` `certificates` SET may be in any order (8 of the 11 public tokens send chain
  order); the certificates aren't signed, and the signer's is bound by `signingCertificate` and
  its pin (or the pinned issuer's signature on it), an issuing CA by its pin;
- a `TSTInfo` extension may encode `critical` FALSE explicitly (Sectigo's qualified TSA does);
  the `TSTInfo` is signed as transmitted.

There are no others: explicitly encoded DEFAULTs elsewhere (`RSASSA-PSS-params` `saltLength` 20
or `trailerField` 1, `ESSCertIDv2` SHA-256, `ordering` FALSE) and out-of-order SETs are
`NotCanonical`.

## Tests

- `tests/local.rs`: TEST-ONLY OpenSSL authorities (RSA-3072 and P-384 valid; RSA-2048, P-256,
  P-384 with SHA-256, non-critical or extra extended key usage, bad key usage and an expired
  certificate rejected), plus tokens the tests build and sign themselves for the cases OpenSSL
  won't produce; every negative case of the verification checklist; `genTime` floors.
- `tests/public_tsa.rs`: one token from each of eleven real public authorities, pinned; the
  D51-compliant ones verify and the others are rejected with the algorithm error. Then the six
  D61 authorities pinned by issuing CA, over those tokens and one more each fetched later the
  same day (with all three of Microsoft's per-HSM leaves seen): each verifies, carries its CA,
  and fails under a leaf pin or another authority's CA.
- `tests/ca_pins.rs`: issuing-CA pins over TEST-ONLY chains (P-384 and RSA-3072): every leaf
  rejection (no, non-critical or extra EKU, a CA leaf, a weak key, expired), every issuer
  rejection (unpinned, the pinned CA's sibling, a bad signature, an expired, weak or non-CA
  issuer, a disallowed certificate-signature algorithm), a two-level chain, the CVE-2026-39984
  shape (a decoy certificate in the token that passes where the signer's fails), and a token
  matching two authorities.
- `tests/negative.rs`: every other rejection branch (RSA-PSS parameters and their explicit
  DEFAULTs, algorithm mismatches, `CMSAlgorithmProtection`, `issuerSerial`, signed-attribute and
  `TSTInfo` errors, `SignerCount(0)`, an ambiguous signer), several pins per authority, the
  authority-list rules, and the input limits.
- `tests/fuzz.rs`: every truncation of valid tokens and responses, and a bit flip at every byte
  of the local tokens (every 7th byte of three public tokens), under signing-certificate and
  issuing-CA pins; nothing panics, and a mutated token either fails or yields exactly the
  original attestation.

Fixtures and their regeneration commands: [`tests/fixtures/README.md`](tests/fixtures/README.md).

## Dependencies

RustCrypto: `x509-cert`, `der`, `spki`, `rsa` (verification only), `p384`, `sha1` (only to match
`ESSCertID`) and `sha2`; issuing-CA pins need nothing new. The CMS structures (`src/cms.rs`) are defined here with `der` derives
rather than taken from `cms`, whose only release on `der` 0.8 is a release candidate (and which
sorts SETs while decoding). The
`rsa` crate's Marvin advisory (RUSTSEC-2023-0071) concerns decryption timing and is fixed in
0.10.0; this crate never decrypts or holds a private key. `x509-tsp` was not used: its only
release on `der` 0.8 is a release candidate that also pulls in `cmpv2`, and the few RFC 3161
structures are defined here with `der` derives.

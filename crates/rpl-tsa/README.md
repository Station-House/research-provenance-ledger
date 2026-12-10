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
- **Authorities are pinned by the SHA-256 of their signing certificate** (DER), as the genesis
  lists them. The pin is the trust anchor: there is **no path validation** to a root store and
  **no revocation checking**. When an authority rotates its signing certificate, its tokens stop
  verifying until the pin changes, which in the ledger is a `ParamChange` to `P_tsa_list`
  (SPEC §7.5). Public authorities rotate often (see the fixtures table: one public signing
  certificate is valid for six weeks).
- **Algorithms (D51):** RSA with a modulus of at least 3072 bits (PKCS#1 v1.5 or PSS) with
  SHA-256, SHA-384 or SHA-512, or ECDSA P-384 with SHA-384 or SHA-512. Everything else
  (RSA-2048, P-256, SHA-1, Ed25519, …) is a `Disallowed` error naming what was found. These are
  classical signatures; every token is logged in the composite-signed log, so a token forged
  after a classical break contradicts the logged one (SPEC §21).

## API

```rust,ignore
// Request (send with Content-Type: application/timestamp-query).
let req: Vec<u8> = TimeStampRequest::for_checkpoint(origin, size, &root, Some(nonce));

// Response → token (the ledger logs the token, not the response).
let token: Vec<u8> = token_from_response(&response_der)?;

// One token.
let att: TimeAttestation =
    verify_token(&token, &checkpoint_imprint(origin, size, &root), &authorities, Some(&nonce))?;

// A checkpoint's tokens: one attestation per distinct authority, plus the failures.
let (atts, errors) = attestations(&tokens, &imprint, &authorities);
```

`authorities` is any slice of `PinnedAuthority` (implemented for `(name, [u8; 32])`).
`TimeAttestation` carries the authority's index and name, `gen_time_ms` (`genTime` floored to
whole seconds, in Unix milliseconds), the serial number, policy, signature algorithm and key
size, certificate hash, and the recorded-but-unchecked accuracy, `tsa` name, nonce and ordering.
`verify_token_with_certificates` accepts the signer's certificate out of band, for tokens issued
without `certReq`.

The full verification checklist is in the crate documentation (`src/lib.rs`).

## Strict DER, and its two exceptions

Every structure is decoded completely (trailing bytes are an error) and re-encoded, and the
re-encoding must equal the input. Two deviations from DER appear in real public tokens and are
tolerated, because neither lets anyone change signed bytes unnoticed:

- the `SignedData` `certificates` SET may be in any order (8 of the 11 public tokens send chain
  order); the certificates aren't signed, and the signer's is bound by `signingCertificate` and
  the pin;
- a `TSTInfo` extension may encode `critical` FALSE explicitly (Sectigo's qualified TSA does);
  the `TSTInfo` is signed as transmitted.

## Tests

- `tests/local.rs`: TEST-ONLY OpenSSL authorities (RSA-3072 and P-384 valid; RSA-2048, P-256,
  P-384 with SHA-256, non-critical or extra extended key usage, bad key usage and an expired
  certificate rejected), plus tokens the tests build and sign themselves for the cases OpenSSL
  won't produce; every negative case of the verification checklist; `genTime` floors.
- `tests/public_tsa.rs`: one token from each of eleven real public authorities, pinned; the
  D51-compliant ones verify and the others are rejected with the algorithm error.
- `tests/fuzz.rs`: every truncation of valid tokens and responses, and a bit flip at every byte
  of the local tokens (every 7th byte of three public tokens); nothing panics, and a mutated
  token either fails or yields exactly the original attestation.

Fixtures and their regeneration commands: [`tests/fixtures/README.md`](tests/fixtures/README.md).

## Dependencies

RustCrypto: `cms` (pinned to `=0.3.0-rc.2`, the only release on `der` 0.8), `x509-cert`, `der`,
`spki`, `rsa` (verification only), `p384`, `sha1` (only to match `ESSCertID`) and `sha2`. The
`rsa` crate's Marvin advisory (RUSTSEC-2023-0071) concerns decryption timing and is fixed in
0.10.0; this crate never decrypts or holds a private key. `x509-tsp` was not used: its only
release on `der` 0.8 is a release candidate that also pulls in `cmpv2`, and the few RFC 3161
structures are defined here with `der` derives.

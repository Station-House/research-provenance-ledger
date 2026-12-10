# Brief: `rpl-tsa`: RFC 3161 timestamp-token verification for the TSA phase

## Working setup
- **Repo:** the **public** `Station-House/research-provenance-ledger`.
- **Worktree:** `<workspace>/rpl-tsa`.
- **Branch:** `rust/rpl-tsa`, from main at `92ded4e`.
- **Commit and push** the branch. **Don't open a PR, merge or tag.**
- **Report:** write it to `<scratch>/tsa-report.md`.

Another agent is building the sequencer worker on a different branch in parallel and is editing `crates/rpl-tlog` (adding a receipt wire format, version 0.3.1). **So don't touch `crates/rpl-tlog` or `crates/rpl-sig`.** This PR is a new standalone crate, `crates/rpl-tsa`, plus a workspace member line and CI coverage. Integration into `rpl-tlog`'s checkpoint verification comes in a later PR. In your report, propose the integration API that PR should add.

**Rust:** `export PATH=/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH`.

**The bar** (the workspace's own commands):
- `cargo fmt --all --check`;
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` (pedantic);
- `cargo test --workspace --all-features`;
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`;
- `cargo build --target wasm32-unknown-unknown -p rpl-tsa`.

## Read first
- `SPEC.md`:
  - §7.2, the Attestations and Granularity bullets: the TSA phase, D48 and D51.
  - §7.5, the `P_k_tsa ≥ 3` hard bound.
  - §21, the classical timestamp authorities residual.
  - §22, D48–D51.
- `crates/rpl-tlog/src/genesis.rs`: `TimestampAuthority` is a name plus the **SHA-256 of the authority's certificate**, pinned at genesis.
- `crates/rpl-tlog/src/time.rs` and `witness.rs`: how attestation times are used (whole seconds, `t + 999 ms` rounding, earliest and latest).

## What the spec fixes (don't change it)
- A token attests the **SHA-256 of the canonical checkpoint text** `<origin>\n<size>\n<base64(root)>\n` (the first three lines of the checkpoint note, without extension lines or signatures). `messageImprint` must use SHA-256, and its `hashedMessage` must equal that digest.
- Authorities are pinned by the **SHA-256 of their signing certificate** (DER). The pin *is* the trust anchor. There is no path validation to a root store and no revocation checking: say so in the docs, and note that a TSA certificate rotation needs a `ParamChange`.
- **Allowed signature algorithms (D51):**
  - RSA with a modulus of at least 3072 bits (PKCS#1 v1.5 or PSS) and SHA-256, SHA-384 or SHA-512;
  - ECDSA P-384 with SHA-384 (or SHA-512).

  Everything else is rejected with a specific error: RSA-2048, P-256, SHA-1, Ed25519 and so on.
- `genTime` is floored to whole seconds (§7.2 Granularity) and returned as Unix milliseconds that are a multiple of 1000. Accept fractional seconds in `GeneralizedTime` and floor them. Reject a time before 1970 or one that doesn't fit.
- **Distinctness:** `k_tsa` counts distinct authorities, each at most once. That counting belongs to the later integration, but provide a helper that, given tokens and the genesis authority list, returns the verified attestations with duplicates per authority collapsed.

## What to verify in a token (CMS SignedData, RFC 5652; RFC 3161; RFC 5816)
- The ContentInfo is SignedData. Its eContentType is `id-ct-TSTInfo`. The eContent is present.
- The SignedData has exactly one SignerInfo.
- **The signer's certificate** is in `certificates` (so requests must set `certReq = true`). It is found by matching the SignerIdentifier, whether issuerAndSerialNumber or subjectKeyIdentifier. Its SHA-256 must equal the pinned hash of one of the given authorities. Optionally, allow the caller to supply the certificate out of band when the token lacks it.
- **Signed attributes** are present and include:
  - `content-type` = `id-ct-TSTInfo`;
  - `message-digest` = the hash of the eContent;
  - `signingCertificate` (ESSCertID, SHA-1) or `signingCertificateV2` (ESSCertIDv2, default SHA-256), which identifies that certificate.

  The signature is over the DER of the signed attributes as a SET OF, re-encoded per RFC 5652 §5.4.
- **The certificate:**
  - its extended key usage is **exactly** `id-kp-timeStamping` and marked critical (RFC 3161 §2.3);
  - its key usage, if present, allows `digitalSignature` or `nonRepudiation`;
  - `genTime` lies within its validity period.
- **TSTInfo:**
  - version 1;
  - messageImprint as above;
  - if the caller gives a nonce, it must match.

  Record the policy OID, serial number, accuracy and the `tsa` name in the output, but they aren't checked against anything.
- **Strict DER.** The token must parse completely, and reject trailing bytes. Malformed input returns an error and never panics; add a fuzz-style test that feeds truncations and bit flips of valid tokens.

## API (sans-I/O, wasm-friendly, no network)
- `TimeStampRequest::for_checkpoint(origin, size, root, nonce: Option<[u8; 16]>) -> Vec<u8>`: the DER `TimeStampReq`, with SHA-256 imprint, `certReq = true` and no policy.
- `verify_token(token_der, expected_imprint: &[u8; 32], authorities: &[(name, cert_sha256)], nonce: Option<&[u8]>) -> Result<TimeAttestation, TsaError>`. `TimeAttestation` carries:
  - the authority index and name;
  - `gen_time_ms`, floored;
  - serial;
  - policy;
  - the signature algorithm;
  - the certificate hash.
- Also accept a full `TimeStampResp`: check that the PKIStatus is granted or grantedWithMods, then extract the token. Offer a helper that turns a response into a token, since the logged record should hold the token.
- `attestations(tokens, expected_imprint, authorities) -> (Vec<TimeAttestation>, Vec<(usize, TsaError)>)`: one attestation per distinct authority, the first valid one for each, plus the errors.
- **Enums:** `#[non_exhaustive]` on the error and algorithm enums.
- **Crate attributes:**
  - `#![forbid(unsafe_code)]`;
  - `missing_docs`;
  - `rust-version = "1.88"`, or explain why it needs to be higher.

## Libraries
Use RustCrypto: `cms`, `x509-cert`, `der`, `spki`, `rsa` (verification only), `p384`, `sha1` (only for ESSCertID matching) and `sha2`. Check whether `x509-tsp` (RustCrypto formats) is mature enough for `TimeStampReq`/`TSTInfo`. If it isn't, define the few ASN.1 structs with `der` derives. Pin the versions, and check that every dependency is current and has no open RustSec advisory that affects verification (`cargo audit` if available, otherwise say so). The `rsa` crate's Marvin advisory concerns decryption timing; verification isn't affected, but note it.

## Tests
- **Local fixtures** made with OpenSSL (`openssl ts`; OpenSSL 3.x or later is installed). Create test TSA certificates:
  - **valid:** RSA-3072 and P-384;
  - **rejected:** RSA-2048, P-256, a certificate without the critical timeStamping EKU, and an EKU with extra purposes.

  Produce tokens over a fixed checkpoint text. Commit the fixtures plus a `tests/fixtures/README.md` with the exact regeneration commands. Fixture certificates are test-only; label them so.
- **Real public authorities.** Fetch one token each from a few well-known public RFC 3161 TSAs (for example DigiCert, Sectigo, GlobalSign, FreeTSA, Apple, Entrust; whichever respond), using `curl` with `Content-Type: application/timestamp-query`. Each request covers the SHA-256 of a fixed, public test checkpoint text, such as `example.org/rpl-test\n1\n<base64 of 32 zero bytes>\n`. Send nothing else: no identifying data, and no headers beyond `curl`'s defaults.
  - Commit the responses as fixtures.
  - **Report each authority's signing algorithm and key size, and whether it meets D51** (RSA-3072+ or P-384). The `P_tsa_list` choice depends on this table, so make it accurate.
  - The tests check that the D51-compliant ones verify and that the others are rejected with the algorithm error. Pin each authority's certificate hash from its fixture.
- **Negative tests:**
  - a wrong imprint;
  - a wrong pin;
  - a tampered TSTInfo, signed attributes or signature;
  - a missing signed attributes or `signingCertificate`;
  - a wrong ESSCertID;
  - two SignerInfos;
  - a nonce mismatch;
  - `genTime` outside the certificate validity;
  - a non-granted status;
  - trailing bytes;
  - the fuzz-style truncations and bit flips.
- **`attestations()`:** two tokens from the same authority count once; a mix of valid and invalid.
- **Floor rounding:** `genTime` with fractional seconds, and with `.999`.

## Hygiene
- Public repo: no local paths and no private names.
- Add the crate to the workspace, and to `.github/workflows/rust.yml`'s clippy, test, doc and wasm build steps, pinned as the existing workflows are.
- Add `README.md` and `CHANGELOG.md` for the crate, version 0.1.0.
- Commit in logical steps. Each message ends with:
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`

## Report
The report covers:
- the API;
- the verification checklist, mapped to the code and to the tests;
- the public-TSA table: the URL, the algorithm and key size, whether it meets D51, the certificate subject and validity, and the hash;
- the dependencies, with versions and advisories;
- the results of the five commands;
- deviations from this brief;
- the integration API you propose for `rpl-tlog`;
- open questions.

Send a short summary at the end.

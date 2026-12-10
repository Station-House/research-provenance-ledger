# Cross-Model Review: Issuing-CA Pins for Timestamp Authorities (`rust/ca-pins`, `ebbc0e9`)

**Verdict: Request changes**

The core cryptographic implementation and trust-rule design in `rpl-tsa` 0.1.2, format-2/3 handling in `rpl-tlog`, and downstream plumbing across `rpl-publisher`, `rpl-ops`, `rpl-log-worker`, and `rpl-publisher-worker` are **sound, with no Blockers**. Requesting changes for one Major versioning/manifest issue (`rpl-tlog` 0.5.1 → 0.6.0 and stale path-dep versions in `rpl-publisher-worker/Cargo.toml`) and two Minor test-coverage gaps.

---

## Findings

### Blocker

None.

### Major

#### M1. `rpl-tlog` version `0.5.1` hides two breaking behavioural changes; bump to `0.6.0`
- **Locations:**
  - `Cargo.toml:14` (`version = "0.5.1"`)
  - `crates/rpl-tlog/CHANGELOG.md:3`
  - `crates/rpl-log-worker/Cargo.toml:25,39`
  - `crates/rpl-publisher/Cargo.toml:33`
  - `crates/rpl-ops/Cargo.toml:16`
  - `crates/rpl-publisher-worker/Cargo.toml:26,34,35` (also left on `rpl-tlog = "0.5.0"` and `rpl-publisher = "0.2.1"` after merge `687df69`)
- **Problem:** Although the Rust type signatures are strictly additive and the engine surface is unbroken, a patch bump (`0.5.0` → `0.5.1`, which Cargo's `^0.5.0` resolves automatically) is not honest for two observable behavioural breaks:
  1. `Genesis::new(params)` now emits format 3 (`0x03`) instead of format 2 (`0x02`), changing the encoded bytes, the genesis pin (`SHA-256(0x00 ‖ bytes)`), and the cryptographic meaning of `params.timestamp_authorities` (leaf pins → issuing-CA pins). The repo's own vector tests (`crates/rpl-tlog/tests/v0_3_0.rs`, `v0_3_1.rs`, `v0_4_1.rs`) all broke under `Genesis::new` and had to flip byte 0 back to `0x02`.
  2. `WitnessPolicy::policy_digest()` now hashes `"rpl-witness-policy-digest/v2\n"` plus a trailing pin-kind byte, changing the digest returned for identical `WitnessPolicy::from_parts` calls.
- **Fix:** Bump workspace / `rpl-tlog` version to `0.6.0`, update all four downstream crates' `rpl-tlog` path dependency versions (`rpl-log-worker`, `rpl-publisher`, `rpl-ops`, and `rpl-publisher-worker`, updating `rpl-publisher-worker`'s `rpl-publisher` dep from `"0.2.1"` to `"0.2.2"` as well), and update `CHANGELOG.md` / `README.md` / `tests/v0_5_1.rs` references accordingly. Because the consensus engine pins by git tag, doesn't call `Genesis::new`, and its surface signatures are unchanged, `0.6.0` costs it nothing while staying SemVer-honest.

### Minor

#### m1. Missing negative tests for `signatureAlgorithm ≠ tbsCertificate.signature`, `AmbiguousAuthority`-before-validity, and duplicate pinned CA certs
- **Locations:**
  - `crates/rpl-tsa/tests/ca_pins.rs` (covering `crates/rpl-tsa/src/verify.rs:963`, `:982-992`, `:1025-1028`, `:1048-1067`)
- **Problem:** Three subtle branches in `verify.rs` have no direct test in `tests/ca_pins.rs`:
  1. `leaf.signature_algorithm() != leaf.tbs_certificate().signature()` (`verify.rs:1026`).
  2. The interaction between `AmbiguousAuthority` and `check_issuer_validity`: a token carrying one valid CA pinned by authority A and one expired CA (same subject & key) pinned by authority B must still fail closed with `AmbiguousAuthority`, whereas the same pair pinned under *one* authority (expired CA first in the bag, valid CA second) must succeed.
  3. A pinned CA certificate repeated twice in the token bag (the deduplication fix in `ebbc0e9`, `verify.rs:963`).
- **Fix:** Add targeted tests in `crates/rpl-tsa/tests/ca_pins.rs`:
  - Clone `leaf-p384`, mutate only its outer `signatureAlgorithm` (e.g., to `sha384WithRSAEncryption` or adding NULL parameters while leaving `tbsCertificate.signature` untouched), and assert `IssuerError::SignatureAlgorithm`.
  - Generate (or construct) an expired re-issued CA with `ca-p384`'s key and subject (or test at a `genTime` outside one of two CAs' validity windows) and assert `AmbiguousAuthority` across two authorities and `Ok` under one authority with `[expired, valid]` order.
  - Verify `p384_token("leaf-p384", &["ca-p384", "ca-p384"])` succeeds cleanly.

#### m2. `policy_without_d2` in `rpl-publisher` tests omits `.with_tsa_pin_kind(...)`, so the test mixes pin-change and pin-kind-change
- **Location:** `crates/rpl-publisher/tests/scan_state.rs:82-95`
- **Problem:** `policy_without_d2` calls `WitnessPolicy::from_parts(...)` without `.with_tsa_pin_kind(...)`. Since `from_parts` defaults to `PinKind::SigningCertificate` while `world.genesis` is format 3 (`PinKind::IssuingCa`), `stricter` differs from `world.policy()` in *both* its pin list and its pin kind (unlike `crates/rpl-tlog/tests/v0_5_0.rs:1304`, which chains `.with_tsa_pin_kind(TsaPinKind::IssuingCa)`). At line 631, `assert_ne!(stricter.policy_digest().0, world.policy().policy_digest().0)` would still pass even if `policy_digest()` stopped hashing individual pins.
- **Fix:** Chain `.with_tsa_pin_kind(world.genesis.tsa_pin_kind())` onto `WitnessPolicy::from_parts(...)` at `crates/rpl-publisher/tests/scan_state.rs:94`.

### Nit

#### n1. `other_public_authorities_fail_under_the_six_ca_pins` blurs Apple's CA-key error with a leaf-key error
- **Location:** `crates/rpl-tsa/tests/public_tsa.rs:440-469`
- **Problem:** The comment at line 440 states that Apple's RSA-2048 leaf and SSL.com's P-256 leaf fail D51, and lines 458-468 accept `TsaError::Disallowed(_) | TsaError::Issuer { error: IssuerError::Key(_), .. }` for both. Inspection of the committed fixtures shows `apple.tsr`'s issuing CA (`Apple Timestamp Certification Authority`) is itself RSA-2048, so Apple fails on the CA key (`IssuerError::Key(Disallowed::RsaModulusTooSmall { bits: 2048 })`), whereas `sslcom.tsr`'s issuing CA is RSA-4096 and fails on the P-256 leaf (`TsaError::Disallowed(Disallowed::Curve { .. })`).
- **Fix:** Assert the exact expected `Err(...)` for `apple` and `sslcom` separately and clarify the comment at `crates/rpl-tsa/tests/public_tsa.rs:440`.

#### n2. `rpl-publisher-worker/Cargo.toml` dependency versions not bumped after merge
- **Location:** `crates/rpl-publisher-worker/Cargo.toml:26,34,35`
- **Problem:** Merge commit `687df69` resolved `README.md`, `rpl-publisher/Cargo.toml`, `rpl-publisher/CHANGELOG.md`, and `rpl-publisher/src/bin/rpl-publisher.rs` cleanly, but left `crates/rpl-publisher-worker/Cargo.toml` specifying `rpl-publisher = "0.2.1"` and `rpl-tlog = "0.5.0"`.
- **Fix:** Resolved automatically by M1 (update to `rpl-publisher = "0.2.2"` and `rpl-tlog = "0.6.0"`).

---

## Checklist Verification

### 1. Trust-rule soundness (`crates/rpl-tsa/src/verify.rs`, `algorithm.rs`)
- **Direct one-level issuance only:** Verified. `pinned_issuers` (`verify.rs:949-993`) inspects only `bag` (never `extra_certificates`), filters strictly by `SHA-256(DER(candidate))` against authority pins, requires `I.subject == S.issuer` in DER (`verify.rs:999-1008`), and verifies `S`'s signature directly under `I`'s public key (`verify.rs:1041`). Two-level chains fail with `SubjectMismatch` (and even with a subject collision would fail `BadSignature`), sibling CAs fail `BadSignature`, unpinned cross-signed/re-issued CAs fail `NoPinnedIssuer`, and out-of-band CAs are never searched.
- **Leaf profile on `S`:** Verified. `check_certificate_profile(&cert)` (`verify.rs:906-932`) enforces critical EKU equal to `[id-kp-timeStamping]`, `keyUsage` (if present) allowing `digitalSignature` or `nonRepudiation`, and `basicConstraints` absent or `cA == false` (rejecting malformed or repeated extensions via `x509-cert`'s `get_extension`). `signer_key` (`algorithm.rs:206-268`) enforces RSA-3072..8192 (`rsaEncryption` only) or P-384. `within_validity` (`verify.rs:458-472`) checks `notBefore ≤ genTime ≤ notAfter` with fractional-second boundary handling at `notAfter`. A CA cannot self-sign as `S` because `check_certificate_profile` requires `!bc.ca` while `check_issuer` requires `bc.ca`.
- **Pinned CA checks on `I`:** Verified (`verify.rs:997-1043`, `1048-1067`): `basicConstraints` present with `cA == true` (rejecting absent, false, malformed, or repeated), `keyUsage` (if present) includes `keyCertSign`, D51 key floor via `signer_key`, `leaf.signature_algorithm() == leaf.tbs_certificate().signature()` (exact `AlgorithmIdentifierOwned` equality), allowlist (`certificate_signature_algorithm`, `algorithm.rs:372-400`: `sha256/384/512WithRSAEncryption` with absent/NULL params for RSA; `ecdsa-with-SHA384` with absent params for P-384; everything else rejected), and `genTime` inside `I`'s validity.
- **CVE-2026-39984 shape:** Verified impossible. `find_signer_certificate` (`verify.rs:705-726`) requires a unique `S` matching `SignerInfo.sid` (rejecting `AmbiguousSigner` if two distinct certs match). `check_signed_attributes` binds `S`'s exact DER hash via `ESSCertID`/`ESSCertIDv2`, and `verify_signature` verifies `SignerInfo.signature` under `S`'s key. Every leaf check takes `&cert` (`S`) directly. The bag is only used to locate pinned issuers `I` whose subject and signature bind directly to `S`.
- **Strict DER / no re-encoding gap:** Verified. Every certificate in `bag` (`token_certificates`, `verify.rs:690-701`) and `extra_certificates` (`verify.rs:712`) passes `decode_strict` (`error.rs:299-308`), confirming `cert.to_der() == input_bytes`. Because `Certificate` is `SEQUENCE { tbsCertificate, signatureAlgorithm, signature }`, `leaf.tbs_certificate().to_der()` is byte-identical to the signed `tbsCertificate` bytes in the transmitted certificate.
- **RSA & ECDSA verification (`algorithm.rs:470-523`):** Verified. RSA PKCS#1 v1.5 hashes with the algorithm's SHA-256/384/512 and verifies full DigestInfo padding via `rsa::Pkcs1v15Sign::new::<D>()`. ECDSA P-384 decodes `ECDSA-Sig-Value` with non-negative `UintRef`s, enforces strict DER round-trip equality (`sv.to_der() == signature`), bounds `r`/`s` to ≤ 48 bytes, rejects zero/out-of-range scalars via `p384::ecdsa::Signature::from_slice`, and calls `verify_prehash` with SHA-384.

### 2. Counting
- One token cannot count for two authorities: `validate_authorities` (`verify.rs:130-137`) and `rpl-tlog`'s `validate_policy` (`genesis.rs:411-415`) forbid any pin under two names at config time (`validate_policy` also forbids duplicate pins within one authority and duplicate authority names). At verification time, `pinned_issuers` collects every distinct valid pinned issuer in the bag (deduplicated per cert hash by `checked`, `verify.rs:957-966`) and fails closed with `TsaError::AmbiguousAuthority` if valid issuers map to more than one authority name (`verify.rs:978-991`).
- Running `AmbiguousAuthority` before `check_issuer_validity` (`verify.rs:321` vs `:355`) is the stricter, fail-closed order: an authority list where two distinct authorities pin re-issued/cross-signed CAs with the same key and subject violates D55 independence anyway, and rejecting before validity ensures such a token counts for neither even if one CA has expired. Unrelated pinned CAs in the bag fail `check_issuer` (`SubjectMismatch`) and do not enter `valid`, so stuffing another authority's CA into a token cannot trigger a DoS.
- One authority cannot count twice: `attestations_with_pin_kind` (`verify.rs:583`) keeps the first valid token per `authority_name`, and `SealRequest::check_for_append` (`seal.rs:869`) rejects `RepeatedAuthority`.

### 3. Format 2/3 compatibility
- `Genesis::from_bytes` (`genesis.rs:592-675`) decodes `0x02` as `PinKind::SigningCertificate` and `0x03` as `PinKind::IssuingCa`, re-encoding each with its own format byte and distinct `pin()`. `Genesis::new` emits format 3.
- All verification paths consistently read the pin kind from the genesis/policy:
  - `WitnessPolicy::from_genesis` (`witness.rs:183-195`) propagates `genesis.tsa_pin_kind()`.
  - `SealRequest::check_for_append` (`seal.rs:860-868`) and `SealRecord::attest` / `SealScanner` (`seal.rs:1078-1083`) use `policy.tsa_pin_kind()`.
  - `rpl-publisher/src/tokens.rs:142-149,183` verifies each fetched token with `genesis.tsa_pin_kind()` (note: `fetch_one` verifies against that single authority's pins so another authority's response cannot spoof it; `check_for_append` and `SealScanner` then enforce cross-authority `AmbiguousAuthority`).
  - `rpl-publisher-worker` (`run.rs:443`, `github.rs:923`) passes `publisher.log().policy()` (from `LogConfig::new` → `WitnessPolicy::from_genesis`) to `verify_tip` and `seal_once_with_state` / `audit`.
- `WitnessPolicy::policy_digest()` (`witness.rs:402-441`) binds the v2 domain header and pin-kind code (`1` leaf, `2` CA), and `rpl_tsa::VERSION` bumped to `0.1.2`, invalidating saved scan states across pin kinds and versions.

### 4. Engine surface (`rpl-tlog`, default features off)
- Verified via `git diff origin/main...HEAD -- crates/rpl-tlog/src/` and `cargo check -p rpl-tlog --no-default-features` (passes cleanly).
- `TileSet`, `ClientState`, `TileError`, `rpl_sig` re-export, and `WitnessPolicy::from_parts` have zero breaking signature changes; every public addition in `rpl-tlog` (`GENESIS_FORMAT_CA_PINS`, `Genesis::format`, `Genesis::tsa_pin_kind`, `TsaPinKind`, `WitnessPolicy::tsa_pin_kind`, `WitnessPolicy::with_tsa_pin_kind`) is purely additive.

### 5. Recommendations on the builder's open questions (report §8)
1. **`rpl-tlog` 0.5.1 vs 0.6.0:** **Make it `0.6.0`** (see M1). Changing `Genesis::new`'s wire format/pin/pin semantics and `policy_digest()` outputs is a breaking behaviour change that should not ship in a patch release.
2. **Public constructor for format-2 genesis:** **Keep omitted.** Decoding format 2 in `Genesis::from_bytes` is sufficient for backward compatibility; omitting a public format-2 encoder prevents accidentally minting new leaf-pinned geneses.
3. **Recording matched CA pin in `TimeAttestation`:** **Defer to `rpl-tsa` 0.2.0.** At the next breaking release, mark `TimeAttestation` `#[non_exhaustive]` and add `issuer_cert_sha256: Option<[u8; 32]>` (recording the valid-at-`genTime` CA pin that matched) to support CA-rotation telemetry before pruning retired pins.
4. **CA-pin variant of `verify_response`:** **Optional / nice-to-have.** Adding `verify_response_with_pin_kind` is ~7 lines, additive, and prevents callers from mistaking `verify_response` for a format-3 helper, though not blocking since `rpl-publisher` uses `token_from_response` + `verify_token_with_pin_kind`.
5. **`rpl-ops` JSON `pins` → `ca_pins` (refusing `pins`):** **Approve as built (`rpl-ops` 0.2.0).** Leaf hashes and CA hashes are syntactically identical 64-hex strings; refusing `pins` via `deny_unknown_fields` prevents an operator from silently encoding leaf hashes into a format-3 genesis.
6. **RSA-PSS for certificate signatures:** **Keep closed.** None of the six D61 issuing CAs uses RSA-PSS (DigiCert and IdenTrust use `sha256WithRSAEncryption`; Sectigo, GlobalSign, Microsoft, and Certum use `sha384WithRSAEncryption`). Keep the attack surface closed until an actual authority requires it.
7. **Issuer EKU, `pathLenConstraint`, AKI/SKI as defence in depth:**
   - **`pathLenConstraint`:** **Do NOT require `pathlen:0`.** Inspecting the six committed real issuing CAs shows **Certum** (`Certum Timestamping 2021 CA`) and **Microsoft** (`Microsoft Public RSA Timestamping CA 2020`) have `CA:TRUE` with **no `pathLenConstraint`** — requiring `pathlen:0` would break both. Moreover, RFC 5280 §6.1.4(l)-(m) counts only intermediate CAs in a path, and `rpl-tsa` enforces a 1-level direct path to a non-CA leaf, so any `pathLenConstraint` is already vacuously satisfied.
   - **Issuer EKU:** **Optional defence in depth: if present on `I`, require it to contain `id-kp-timeStamping` (or `anyExtendedKeyUsage`), without requiring presence or criticality.** All six real D61 issuing CAs carry a non-critical EKU of `Time Stamping`, while the TEST-ONLY CAs omit EKU. Checking "if present, must include `id-kp-timeStamping` or `anyExtendedKeyUsage`" won't break any of the six authorities or test fixtures and would catch an operator pinning a non-TSA intermediate CA (e.g., a `serverAuth`-only CA). Low priority because pins are operator-audited and `S` already enforces critical `id-kp-timeStamping`.
   - **AKI/SKI:** **Do NOT require.** All six current leaf/CA pairs do have matching `AKI.keyIdentifier == I.SKI`, but AKI is a non-critical path-building hint (RFC 5280 §4.2.1.1) and may be absent or use issuer+serial form across future leaf rotations. Cryptographic signature verification under `I`'s public key is already authoritative.
8. **§21 residual (compromised issuing CA blast radius):** **Accept and record in the SPEC §21 amendment for CTO sign-off.** Pinning an issuing CA extends the exposure window from a leaf's ~1–2 years to the CA's ~6–15 years and covers any leaf that CA issues, until a `ParamChange` (or local distrust) removes the pin. Per-organisation single-counting (D55/D56) preserves the `f_tsa` bound (still at most 1 faulty authority per compromised CA).

### 6. Fixtures and tests
- **Test run:** `cargo test -p rpl-tsa -p rpl-tlog -p rpl-ops --all-features` passed completely (0 failures across all unit, integration, fuzz, and doc tests).
- **Reproducibility:** Both `crates/rpl-tsa/tests/fixtures/chain/gen.sh` (+ `chain.cnf`) and `crates/rpl-tlog/tests/fixtures/tsa/gen.sh` (+ `ext.cnf`) regenerate the TEST-ONLY chains with OpenSSL 3.4+, delete all CA private keys, mark every fixture certificate subject `TEST-ONLY` (verified across every committed `.cer`), and keep `crates/rpl-tlog/tests/fixtures/tsa/legacy/{a,b,c,d,d2}.cer` byte-identical to `origin/main` (verified). `crates/rpl-log-worker/genesis.dev.bin` differs from `origin/main` only in byte 0 (`0x02` → `0x03`, verified).
- **Negative tests:** All existing negative tests in `ca_pins.rs` assert exact error variants proving they fail at the intended check, subject to the coverage gaps noted in m1 and n1.
- **Real tokens:** `crates/rpl-tsa/tests/public_tsa.rs` verifies all 14 real responses (the 6 D61 authorities + Entrust in `public/`, plus the 6 `samples/` including Microsoft's 3 distinct per-HSM leaves), confirming each carries its issuing CA, verifies under its own CA pin, and fails under leaf pins, leaf-as-CA, and the other 5 CAs.
- **Record budget:** `crates/rpl-tlog/tests/v0_5_1.rs::six_real_authorities_tokens_fit_one_record_with_their_cas` extracts real token bytes directly from the 6 committed `.tsr` files (totalling 37,041 token bytes), producing a 54,359-byte code-1 seal record (11,176 bytes under the 65,535-byte limit).

### 7. Public-repo hygiene
- Verified no local filesystem paths appear anywhere outside `review/`. [local directory names redacted by the orchestrator]
- Verified no private keys are tracked except TEST-ONLY `.pk8` fixtures (`crates/rpl-tsa/tests/fixtures/{local,chain}/*.pk8`, `crates/rpl-tlog/tests/fixtures/tsa/*.pk8`).
- Verified `SPEC.md` and `.github/` are untouched relative to `origin/main`.
- Verified merge commit `687df69` conflict resolutions are clean apart from n2.

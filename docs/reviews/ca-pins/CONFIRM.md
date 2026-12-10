# Confirmation Review: Issuing-CA Pins (`rust/ca-pins`, `e88d50c`)

**Verdict: Approve**

Every finding from `review/REVIEW.md` (M1, m1, m2, n1, n2) is cleanly resolved, the orchestrator's additions (issuer-EKU defence in depth and `verify_response_with_pin_kind`) are sound and strictly additive, the regenerated TEST-ONLY fixtures are clean, and no new issues were introduced.

---

## Remaining Findings

None (0 Blocker, 0 Major, 0 Minor, 0 Nit).

---

## Verification Summary

### 1. Resolution of prior findings (`ebbc0e9..e88d50c`)
- **M1 + n2 (`rpl-tlog` 0.6.0 & manifests):** Resolved in `ad96c4c`.
  - `Cargo.toml:14` bumps the workspace version (`rpl-tlog`) to `0.6.0` (`rpl-sig` stays `0.1.0`).
  - All four downstream path-dependency requirements now specify `rpl-tlog = "0.6.0"` (`rpl-log-worker`, `rpl-ops`, `rpl-publisher`, `rpl-publisher-worker`), and `crates/rpl-publisher-worker/Cargo.toml:4,26,34,35` is bumped to `0.1.1` with `rpl-publisher = "0.2.2"` and a matching `CHANGELOG.md` entry.
  - `Cargo.lock`, `README.md`, `crates/rpl-tlog/CHANGELOG.md`, `crates/rpl-tlog/src/{lib,witness}.rs`, downstream CHANGELOGs/READMEs, and `crates/rpl-tlog/tests/v0_6_0.rs` (renamed from `v0_5_1.rs`) all consistently record `0.6.0` and both behaviour changes (`Genesis::new` format 3; `policy_digest` v2). No stale `0.5.1` references remain outside `docs/`, `review/`, and `package-lock.json`.
- **m1 (missing `ca_pins.rs` tests):** Resolved in `406640c` (`crates/rpl-tsa/tests/ca_pins.rs:456-634`).
  - `the_outer_signature_algorithm_must_equal_the_tbs_signature` rewrites only the outer `signatureAlgorithm` TLV (canonical DER, `tbsCertificate` and `signature` untouched). Using `leaf-sha512` with `SHA512_WITH_RSA_ABSENT` (an allowed form that would verify the exact same RSA signature) proves rejection occurs strictly at `sig_alg != leaf.tbs_certificate().signature()` (`verify.rs:1061`), alongside cross-OID RSA and ECDSA-with-NULL cases.
  - `an_expired_reissued_ca_still_makes_two_authorities_ambiguous` uses the new `ca-p384-reissued-expired` fixture (verified via `openssl` to share `ca-p384`'s exact subject and public key with validity 2020-01-01 to 2021-01-01): proves `AmbiguousAuthority` in both bag orders across two authorities, `Ok` under one authority when expired precedes valid, and `IssuerError::OutsideValidity` when alone.
  - `a_pinned_ca_repeated_in_the_token_counts_once` verifies single counting for repeated valid CAs (alone and alongside another authority's CA) and single error reporting for a repeated non-issuing pinned CA.
- **m2 (`from_parts` pin kind in tests):** Resolved in `e88d50c`.
  - `crates/rpl-publisher/tests/scan_state.rs:83-100,636-647` chains `.with_tsa_pin_kind(world.genesis.tsa_pin_kind())` in `policy_from_parts` and asserts equal digest with all pins plus equal `tsa_pin_kind()` before asserting digest inequality without `d2`.
  - Good catch fixing the same confusion in `crates/rpl-tlog/tests/v0_5_0.rs:1488,1502` (`other_key`, `two_keys`) and adding digest parity in `crates/rpl-tlog/tests/v0_3_0.rs:1359,1365`.
- **n1 (`public_tsa.rs` Apple / SSL.com):** Resolved in `406640c` (`crates/rpl-tsa/tests/public_tsa.rs:459-488`), asserting exact `IssuerError::Key(Disallowed::RsaModulusTooSmall { bits: 2048 })` for Apple's RSA-2048 CA and `Disallowed::Curve { curve: "1.2.840.10045.3.1.7" }` for SSL.com's P-256 leaf.

### 2. Issuer-EKU check & `verify_response_with_pin_kind`
- **Issuer EKU (`crates/rpl-tsa/src/verify.rs:1039-1054`, `algorithm.rs:48`, `error.rs:235-239`):**
  - OIDs `KP_TIME_STAMPING` (`1.3.6.1.5.5.7.3.8`) and `ANY_EXTENDED_KEY_USAGE` (`2.5.29.37.0`) are exact per RFC 5280 §4.2.1.12.
  - Applied strictly to `issuer.tbs_certificate()` inside `check_issuer` (never confused with `leaf`, which retains its strict critical-only `[KP_TIME_STAMPING]` check).
  - Malformed or repeated EKU returns `IssuerError::ExtendedKeyUsage("is malformed or repeated")`; present EKU containing neither OID returns `IssuerError::ExtendedKeyUsage("has neither id-kp-timeStamping nor anyExtendedKeyUsage")`; absent EKU and either criticality are accepted.
  - `IssuerError` is `#[non_exhaustive]`, so the new variant is additive.
  - Covered by `ca_pins.rs::an_issuer_with_an_extended_key_usage_must_allow_timestamping` (`ca-eku-server` rejected; `ca-eku-any`, critical multi-OID `ca-eku-tsa`, and EKU-less `ca-p384` accepted) and all 14 real responses in `public_tsa.rs`.
- **`verify_response_with_pin_kind` (`verify.rs:530-539`, `lib.rs:146`):** Clean additive wrapper over `token_from_response` + `verify_token_with_pin_kind(..., &[])`, verified against all 14 real responses in `public_tsa.rs:380-395` under both pin kinds.

### 3. Regenerated fixtures & hygiene
- Verified all 38 certificates in `crates/rpl-tsa/tests/fixtures/chain/*.cer` carry `TEST-ONLY` in their subject, and inspected `ca-p384-reissued-expired`, `ca-eku-server`, `ca-eku-any`, `ca-eku-tsa`, and their leaves with `openssl`.
- Verified tracked key files contain only the pre-existing TEST-ONLY leaf `.pk8` fixtures (no CA private keys committed).
- Verified `SPEC.md` and `.github/` are untouched relative to `origin/main`, and no local paths appear outside `docs/` and `review/`.

### 4. Engine surface & tests run
- `cargo check -p rpl-tlog --no-default-features`: passed; `git diff origin/main...e88d50c -- crates/rpl-tlog/src/` confirms all `pub` changes are strictly additive (`TileSet`, `ClientState`, `WitnessPolicy::from_parts`, `TileError`, `rpl_sig` unbroken).
- `cargo test -p rpl-tsa -p rpl-tlog -p rpl-ops --all-features`: all passed (0 failures; `rpl-tsa` 79 passed including 16 in `ca_pins.rs` and 9 in `public_tsa.rs`, `rpl-ops` 20 passed, all `rpl-tlog` suites and doc-tests passed).
- `cargo test -p rpl-publisher --lib --test scan_state --test offline --test audit --test check_mirror --all-features`: 69 passed, 0 failed (`tests/cli.rs` omitted because its `bootstrap_worker_state_writes_objects_the_worker_opens` test binds a loopback port).

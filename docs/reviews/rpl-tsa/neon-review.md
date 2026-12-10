# Security & Design Review: `rpl-tsa` 0.1.0 (`rust/rpl-tsa`)

## Executive Summary

`crates/rpl-tsa` implements a clean, well-structured, sans-I/O RFC 3161 timestamp-token verifier that matches `SPEC.md` §7.2, §7.5, §21 and D48–D51 closely. The core cryptographic verification path is sound: an adversary cannot forge a token from an unpinned authority, swap the attested `messageImprint`, alter `genTime` outside the signature, or smuggle disallowed algorithms (RSA-2048, P-256, SHA-1, MD5, Ed25519, PSS SHA-1 defaults, or MGF1 hash downgrades) past D51.

Verification commands (`cargo fmt --all --check`, `cargo clippy --all-targets --features serde`, `cargo clippy -p rpl-tsa --all-targets --all-features`, `cargo test -p rpl-tsa --all-features`, `RUSTDOCFLAGS="-D warnings" cargo doc -p rpl-tsa --no-deps`, `cargo build --target wasm32-unknown-unknown -p rpl-tsa`) all pass offline against the vendored tree, and `crates/rpl-tsa/tests/fixtures/local/gen.sh` regenerates all 29 local fixtures cleanly.

There are **no cryptographic blockers**, **4 majors** (authority double-counting when two pins share a name, unbounded input allocations / `SignerInfos` sorting DoS, non-DER explicit DEFAULTs accepted in `RSASSA-PSS-params`, and missing negative tests for several security-critical checks), and **8 minors**. In addition, the proposed `rpl-tlog` integration API in `review/REPORT.md` §7 has important soundness gaps around canonical token selection, `T_ckpt` determinism, and O9a framing that must be addressed before wiring it into `rpl-tlog`.

**Verdict: Request changes** — fix M1–M4 before merging `rust/rpl-tsa`, and incorporate the §9 integration constraints into the subsequent `rpl-tlog` PR.

---

## Adversarial Checklist Summary

| Area | Assessment |
|---|---|
| 1. CMS `SignedData` path | Sound. `SignerIdentifier` matching (issuer+serial or SKI), canonical `SET OF` (`0x31`) re-encoding of received `signedAttrs` (enforced by `decode_strict` on `SignedData`), `content-type`, `message-digest`, `ESSCertID`/`ESSCertIDv2` (including `issuerSerial`), `CMSAlgorithmProtection`, and digest/signature/key agreement are all enforced. Minor SKI-lookup edge case (m2). |
| 2. D51 allow-list | Sound. RSA ≥ 3072 (PKCS#1 v1.5 or PSS) with SHA-256/384/512; P-384 ECDSA with SHA-384/512 (leftmost-384-bit SHA-512 truncation verified in vendored `ecdsa::hazmat::bits2scalar`). SHA-1, MD5, RSA-2048, P-256, explicit EC curves, Ed25519, and PSS SHA-1/MGF1 mismatches are rejected everywhere they can enter. SHA-1 is used *only* for `ESSCertID` v1 binding of a certificate already pinned by SHA-256. Explicit DEFAULTs in `RSASSA-PSS-params` are missed (M3). |
| 3. Certificate checks | Sound. Critical EKU == `[id-kp-timeStamping]`; KU (if present) includes `digitalSignature` or `nonRepudiation`; `notBefore ≤ genTime ≤ notAfter` handles fractional seconds at `notAfter` accurately; SHA-256 pin is computed over exact canonical DER bytes. |
| 4. `TSTInfo` & `genTime` | Sound. Version 1, SHA-256 `messageImprint`, unsigned nonce comparison, no critical extensions, strict DER `GeneralizedTime` (`YYYYMMDDhhmmss[.s+]Z`, no trailing zeros, no leap seconds, ≥ 1970, ≤ 9 fraction digits, overflow-free `u64` arithmetic, floored to whole seconds). |
| 5. Strict-DER tolerances | Both documented tolerances (`certificates` SET order; explicit `critical FALSE` on `TSTInfo` extensions) are safe and cannot alter signed bytes undetected. However, a third non-DER form — explicit `saltLength = 20` and `trailerField = 1` in `RSASSA-PSS-params` — is inadvertently accepted (M3). |
| 6. `attestations()` | Distinctness bug if two pins share an authority name (M1). Duplicate cert hashes under different names safely collapse onto the first entry. |
| 7. Robustness & advisories | No panics found (`#![forbid(unsafe_code)]`; `der::SliceReader::read_nested` bounds inner lengths to the input slice). However, there are **no input size caps** (M2). Vendored lock versions patch all known advisories checked (`rsa 0.10.0`, `crypto-bigint 0.7.12`, `ctutils 0.4.9`, `cmov 0.5.4`, `sha2 0.11.0`, `base64 0.22.1`, `der 0.8.3` introsort fix); offline review cannot query live RustSec DB directly. `cms = "=0.3.0-rc.2"` is an exact RC pin (m1). |
| 8. Test fixtures | Reproducible (`gen.sh` works cleanly). Local private keys (`*.pk8`) are intentionally committed throwaway fixtures clearly labelled `TEST-ONLY`. Public fixtures cover only the fixed public test checkpoint `example.org/rpl-test`, size 1, zero root, with no nonce or identifying metadata. No local paths or private names leaked in the crate or diff. |

---

## Findings

### Blockers (B)

None.

---

### Majors (M)

#### M1. `attestations()` deduplicates only by `authority_index`, counting one authority twice if two pins share a name
- **Where:** `crates/rpl-tsa/src/verify.rs:346-364` (specifically line 356) and `crates/rpl-tsa/src/verify.rs:176-179`.
- **Issue:** `attestations()` promises "one attestation per distinct authority", but deduplicates strictly on `a.authority_index == att.authority_index`. Because `authorities: &[A]` is a public API with no uniqueness validation on `name()`, if a caller passes two pins under the same authority name — for example during certificate rotation (`[("DigiCert", old_pin), ("DigiCert", new_pin)]`, which is the exact pattern implied by `REPORT.md` Open Question 1(a) without changing `PinnedAuthority`) — two tokens from DigiCert match indices `0` and `1` and **both** are returned, counting one authority twice toward `k_tsa`. (While `rpl-tlog`'s current `genesis.rs` enforces unique authority names, `rpl-tsa` is a standalone crate and must enforce its own distinctness contract.)
- **Concrete fix:**
  1. Deduplicate by both index and name in `verify.rs:356`:
     ```rust
     if !out
         .iter()
         .any(|a| a.authority_index == att.authority_index || a.authority_name == att.authority_name)
     {
         out.push(att);
     }
     ```
  2. Document explicitly on `attestations()` and `verify_token()` that: (a) two entries with the same `name()` collapse into one attestation, and (b) two entries with the same `cert_sha256()` resolve to the first matching entry.
  3. Add a unit/integration test in `crates/rpl-tsa/tests/local.rs` passing two different certificates under the same authority name and asserting `attestations()` returns only one attestation.
  4. If Open Question 1(a) is adopted, consider evolving `PinnedAuthority` (before 1.0) to `fn matches_cert(&self, cert_sha256: &[u8; 32]) -> bool` (or `fn cert_sha256s(&self) -> &[[u8; 32]]`) so multi-pin authorities are first-class.

#### M2. Unbounded input sizes allow memory amplification (OOM on `wasm32`) and `SignerInfos` sorting DoS
- **Where:** `crates/rpl-tsa/src/verify.rs:128-146`, `crates/rpl-tsa/src/verify.rs:316-321`, `crates/rpl-tsa/src/verify.rs:402-418`.
- **Issue:** Unlike `rpl-tlog` (`MAX_ENTRY_LEN = 65_535` in `genesis.rs:501` and `MAX_BODY_LEN` in `witness.rs:353`), `rpl-tsa` enforces no input length cap on `token_der`, `response_der`, or `extra_certificates`.
  - Decoding + strict re-encoding in `verify_token_with_certificates` makes ~5–6 simultaneous heap copies of the input (`ContentInfo` owned `Any` + `to_der()` + `signed_data_der` + `SignedData` + `to_der()` + `certificates` clone). A single ~25 MiB untrusted token can exceed Cloudflare Workers' 128 MiB `wasm32` memory limit.
  - Furthermore, `cms`'s `SignerInfos` is a `SetOfVec<SignerInfo>`, which sorts all decoded `SignerInfo`s *during decode* (before `signer_count != 1` is checked at `verify.rs:161`). `SignerIdentifier::value_cmp` (`cms/src/signed_data.rs:176-181`) heap-allocates and DER-encodes both `SignerIdentifier`s on every comparison, creating `O(n log n)` temporary allocations on a large buffer packed with minimal `SignerInfo`s.
  - Every logged TSA token must fit in a single log entry (`MAX_ENTRY_LEN = 65_535` bytes), and all 11 real public TSA responses are 4.3–7.7 KiB.
- **Concrete fix:**
  1. Define explicit caps, e.g. `pub const MAX_TOKEN_LEN: usize = 65_535;` (matching `rpl-tlog`'s `MAX_ENTRY_LEN`) and `pub const MAX_RESPONSE_LEN: usize = 65_535;` (or slightly larger, e.g. `65_535 + 1024`, for status strings), plus a cap on `extra_certificates` (count and per-cert size, e.g. 16 certs × 16 KiB).
  2. Add a `TsaError::TooLarge { what: &'static str, len: usize, max: usize }` variant (or return `TsaError::Malformed`) and check lengths at the very top of `verify_token_with_certificates`, `token_from_response`, and the `extra_certificates` loop before any ASN.1 decoding or allocation.
  3. Add a test verifying oversized inputs are rejected immediately.

#### M3. `RSASSA-PSS-params` accepts non-DER explicit DEFAULT values (`saltLength = 20` and `trailerField = 1`)
- **Where:** `crates/rpl-tsa/src/asn1.rs:291-301` and `crates/rpl-tsa/src/algorithm.rs:361-400` (lines 395–399).
- **Issue:** In RFC 4055 §3.1, `RSASSA-PSS-params` has `saltLength [2] INTEGER DEFAULT 20` and `trailerField [3] INTEGER DEFAULT 1`. Because `RsaPssParams` defines these fields as `Option<u32>` and `Option<u8>` with `optional = "true"`, an explicitly encoded `[2] INTEGER 20` or `[3] INTEGER 1` decodes to `Some(20)` / `Some(1)`, re-encodes identically in `p.to_der()` (passing the canonical check at lines 367–371), and passes `p.trailer_field.is_some_and(|t| t != 1)` at line 395.
  - This contradicts the crate's documented strict-DER guarantee (which claims only two tolerances) and contrasts with `ESSCertIDv2` (`verify.rs:561-566`), which explicitly rejects its encoded DEFAULT.
  - Because `SignerInfo.signatureAlgorithm` is unsigned when `CMSAlgorithmProtection` is absent, an attacker can mutate any valid RSA-PSS token by injecting `[3] 1` (or `[2] 20` when salt length is 20) and the non-DER token will verify.
- **Concrete fix:** In `crates/rpl-tsa/src/algorithm.rs::pss_params` (lines 395–399), reject explicitly encoded DEFAULT values as `NotCanonical`, matching `ESSCertIDv2`:
  ```rust
  match p.trailer_field {
      None => {}
      Some(1) => return Err(TsaError::NotCanonical("RSASSA-PSS-params (explicit default trailerField)")),
      Some(_) => return Err(Disallowed::PssParameters("trailer field is not 1").into()),
  }
  let salt_len = match p.salt_length {
      None => 20,
      Some(20) => return Err(TsaError::NotCanonical("RSASSA-PSS-params (explicit default saltLength)")),
      Some(n) => n,
  };
  ```
  (Also consider whether `salt_len == 0` should be allowed or whether a floor such as `salt_len >= 20` should be enforced; if `0` is intentionally allowed per RFC 4055 §3.1, state it explicitly.)

#### M4. Security-critical rejection branches lack negative tests
- **Where:** `crates/rpl-tsa/tests/local.rs` (and `crates/rpl-tsa/tests/common/mod.rs`).
- **Issue:** Several critical verification checks documented in `REPORT.md` §2 have no negative tests (some have no tests at all):
  1. `RSASSA-PSS` bad parameters: absent params, SHA-1 default digest, MGF1 with SHA-1 default, MGF1 digest ≠ signature digest, non-MGF1 OID, `trailerField != 1`, and explicit DEFAULT `saltLength = 20` / `trailerField = 1`.
  2. Algorithm-agreement mismatches: `sha384WithRSAEncryption` paired with SHA-256 `digestAlgorithm`, RSA signature algorithm with P-384 key, and valid `EcdsaP384` with `SHA-512` (the positive SHA-512 path for P-384 is never tested).
  3. `CMSAlgorithmProtection` mismatch (digest mismatch, signature mismatch, or `macAlgorithm` present).
  4. `ESSCertID` / `ESSCertIDv2` `issuerSerial` mismatch (wrong issuer, wrong serial, multiple `GeneralName`s) and `ESSCertIDv2` with disallowed hash (e.g., SHA-1).
  5. Signed-attribute errors: missing or wrong `content-type`, repeated attribute OID, multi-valued attribute.
  6. `TSTInfo` errors: `version != 1`, non-SHA-256 `messageImprint` algorithm, critical `TSTInfo` extension rejected, explicit `critical FALSE` accepted (currently only exercised by `public/sectigo-qualified`), and out-of-range `Accuracy` (`millis = 0` or `1000`).
  7. CMS structure errors: `SignerCount(0)` and `AmbiguousSigner` (two distinct certificates matching `SignerIdentifier`).
- **Concrete fix:** Add focused negative tests (and one positive P-384 + SHA-512 test) to `crates/rpl-tsa/tests/local.rs` using the hand-rolled DER builder in `crates/rpl-tsa/tests/common/mod.rs`.

---

### Minors (m)

#### m1. Exact release-candidate pin `cms = "=0.3.0-rc.2"`
- **Where:** `crates/rpl-tsa/Cargo.toml:14`.
- **Issue:** `rpl-tsa` already defines `SignedData` locally in `src/asn1.rs` and pulls `cms = "=0.3.0-rc.2"` only for ~80 lines of ASN.1 types (`ContentInfo`, `CmsVersion`, `EncapsulatedContentInfo`, `SignerInfo`, `SignerIdentifier`, `CertificateChoices`, `IssuerAndSerialNumber`, `RevocationInfoChoices`). An exact RC pin prevents interoperability with any downstream crate pulling `cms 0.3.0` final and adds friction before publishing. Also, `cms`'s `CertificateChoices` omits obsolete/attribute-cert variants (`[0]`, `[1]`, `[2]`), and `SignerInfos(SetOfVec<SignerInfo>)` triggers `SignerIdentifier::value_cmp` allocations on decode.
- **Concrete fix:** Either plan to replace `cms` with local `der`-derived structs in `src/asn1.rs` (preferred — drops the RC dependency entirely), or bump to `cms = "0.3"` once 0.3.0 final ships.

#### m2. Malformed SKI on an unrelated chain certificate aborts signer lookup
- **Where:** `crates/rpl-tsa/src/verify.rs:439-442`.
- **Issue:** When `signer.sid` is `SubjectKeyIdentifier`, `matches_sid` calls `tbs.get_extension::<SubjectKeyIdentifier>().map_err(...)?` on *every* certificate in `signed_data.certificates` and `extra_certificates`. If an unrelated intermediate/root CA cert in the chain happens to carry a malformed or duplicate SKI extension, lookup fails with `Malformed` instead of finding the valid pinned signer certificate.
- **Concrete fix:** Match only certificates whose `get_extension::<SubjectKeyIdentifier>()` returns `Ok(Some((_, own))) if own == *ski` (treating malformed/duplicate SKIs on non-matching candidates as `false`), or only propagate the error if no matching certificate is found.

#### m3. `token_from_response` does not check that `timeStampToken` is a `ContentInfo` (`SEQUENCE`)
- **Where:** `crates/rpl-tsa/src/verify.rs:316-321` and `crates/rpl-tsa/src/asn1.rs:103-107`.
- **Issue:** `TimeStampResp.time_stamp_token` is `Option<Any>`. `token_from_response` returns `Ok(bytes)` even if the granted response places a non-`SEQUENCE` ASN.1 value (e.g., `NULL` or `INTEGER 0`) in `timeStampToken`. `verify_response` catches it immediately in `verify_token`, but a standalone caller calling `token_from_response` alone gets non-token bytes.
- **Concrete fix:** Check `token.tag() == Tag::Sequence` (or decode `ContentInfo` via `decode_strict`) in `token_from_response` before returning `Ok`.

#### m4. `ESSCertIDv2` explicit SHA-256 check precedes parameter validation
- **Where:** `crates/rpl-tsa/src/verify.rs:559-568`.
- **Issue:** `Some(alg) if alg.oid == oid::SHA256` returns `NotCanonical("ESSCertIDv2 (explicit default SHA-256)")` even if `alg.parameters` contains non-NULL garbage (e.g., an `INTEGER`), rather than `AlgorithmMismatch`. Also note that in strict ASN.1, `{ algorithm id-sha256, parameters NULL }` is distinct from RFC 5035's `DEFAULT { algorithm id-sha256 }` (parameters absent); rejecting both is safe (RFC 5754 prefers absent parameters), though some legacy TSAs emit `{ id-sha256, NULL }`.
- **Concrete fix:** Validate `digest_algorithm(alg)?` first, then reject `HashAlgorithm::Sha256` with `NotCanonical("ESSCertIDv2 (explicit default SHA-256)")`.

#### m5. Misleading parameter-error messages and undocumented rejection of `id-RSASSA-PSS` SPKI keys
- **Where:** `crates/rpl-tsa/src/algorithm.rs:200-205`, `281-286`, `296-300`.
- **Issue:** Error messages state `"rsaEncryption key parameters must be NULL"` / `"PKCS#1 v1.5 parameters must be NULL"`, while the code uses `params_absent_or_null` (accepting absent parameters too). Additionally, certificates whose `SubjectPublicKeyInfo.algorithm.oid` is `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`, RFC 4055 §1.2) are rejected as `Disallowed::KeyAlgorithm`; this is fail-closed, but undocumented.
- **Concrete fix:** Update the error strings to `"… parameters must be absent or NULL"`, and document in `src/lib.rs` / `src/algorithm.rs` that RSA keys must use `rsaEncryption` in `SubjectPublicKeyInfo` (or add `id-RSASSA-PSS` SPKI support with parameter-matching enforcement if ever needed).

#### m6. `same_unsigned` matches an empty expected nonce slice against integer `0`
- **Where:** `crates/rpl-tsa/src/verify.rs:387-398`.
- **Issue:** `strip_zeros(&[]) == strip_zeros(&[0])`, so passing `nonce: Some(&[])` to `verify_token` accepts a token with `TSTInfo.nonce == 0`.
- **Concrete fix:** Return `false` in `same_unsigned` if `expected.is_empty()`.

#### m7. `attestations()` verifies duplicate tokens for already-counted authorities
- **Where:** `crates/rpl-tsa/src/verify.rs:353-362`.
- **Issue:** Every token in `tokens` undergoes full RSA/ECDSA verification even if its authority was already counted in `out`, after which a valid duplicate is silently dropped. On untrusted batches with many duplicate valid tokens, this wastes CPU. (Note: skipping verification before checking signature validity would omit invalid tokens from the returned `errors` vector, so this is a deliberate trade-off; bounding `tokens` at the caller or documenting the cost suffices.)
- **Concrete fix:** Document in `attestations()` that callers should bound `tokens.len()` before calling, and note that duplicate valid tokens are still cryptographically verified before being dropped.

#### m8. `gen.sh` uses `xxd` without listing it as a prerequisite; minor ASN.1 `SIZE (1..MAX)` looseness
- **Where:** `crates/rpl-tsa/tests/fixtures/local/gen.sh:21`, `crates/rpl-tsa/tests/fixtures/README.md:21`, `crates/rpl-tsa/src/asn1.rs:95,186`.
- **Issue:** `gen.sh` requires `xxd` (in addition to OpenSSL 3.4+), which isn't mentioned in `tests/fixtures/README.md`. Separately, `PKIFreeText` (`status_string`) and `TSTInfo.extensions` are `SEQUENCE SIZE (1..MAX)` in RFC 3161/5280, but `Option<Vec<...>>` accepts empty sequences (`Some(vec![])`). Neither has any security impact.
- **Concrete fix:** Note `xxd` in `tests/fixtures/README.md` (or use `printf '\x30...'` directly), and optionally reject empty `status_string` / `TSTInfo.extensions` sequences if strict RFC 3161 compliance is desired.

---

## Review of Proposed `rpl-tlog` Integration API (`REPORT.md` §7)

### Can the operator bias `T_ckpt` by choosing which tokens to attach, and does `2·f_tsa < P_k_tsa` cover it?

**Partially yes, and partially no:**

1. **What `2·f_tsa < P_k_tsa` *does* cover (the O23 safety envelope):**
   For any set of `m ≥ P_k_tsa` distinct authorities with at most `f_tsa` faulty authorities (`2·f_tsa < P_k_tsa`), we have `f_tsa ≤ ⌊(m−1)/2⌋` and `m − ⌊(m−1)/2⌋ > f_tsa`. Therefore, the lower-middle element `T_ckpt = t_{⌊(m−1)/2⌋}` is **always** bounded by `[min_honest, max_honest]` of the attached honest tokens. In particular:
   - An adversarial operator **cannot backdate** `T_ckpt` earlier than the earliest honest authority's clock at checkpoint creation (so they cannot forge a pre-`merge_deadline` `T_ckpt` to evade O9a).
   - `T_late` (O3 lower bound) holds under the even weaker `f_tsa < P_k_tsa`.

2. **What `2·f_tsa < P_k_tsa` does *not* cover — two real integration risks:**
   - **Bias within `[min_honest, max_honest]` and unbounded upward drift via stateless TSAs:**
     - *Downward bias:* By attaching `f_tsa` backdated faulty tokens plus the `P_k_tsa − f_tsa` earliest honest tokens out of `n_tsa`, the operator can push `T_ckpt` to the *earliest* honest authority's timestamp rather than the population median (still within `P_clock_skew`, which `A-clock` already budgets for).
     - *Upward bias:* Unlike C2SP witnesses, public RFC 3161 TSAs are **stateless** — anyone can query an honest TSA hours or days later over an old checkpoint imprint and receive a valid token with a much later `genTime`. Even with `f_tsa = 0`, attaching tokens fetched late inflates `max_honest` and `T_ckpt` arbitrarily!
   - **Token-set equivocation & O9a false-accusation risk in `open_tsa_checkpoint(note, tokens)`:**
     - The proposed `WitnessPolicy::open_tsa_checkpoint(&self, note: &[u8], tokens: &[T])` computes `T_ckpt` and `T_late` from an **arbitrary caller-supplied `tokens` slice** that is not canonically tied to the log.
     - Two verifiers fed different valid subsets (or the same tokens in a different order when an authority has two logged tokens) will compute **different `T_ckpt` and `T_late` values** for the exact same checkpoint, causing consensus/replay splits on O3's upper bound (`round_time(r) ≤ T_ckpt + P_beacon_lag`), O21's reveal backstop, and O9a!
     - Worse, for **O9a**: a dishonest accuser can take an honest operator's timely checkpoint `C` (created before `merge_deadline`), query `P_k_tsa` honest public TSAs *after* `merge_deadline` on `C`'s imprint, pass those fresh valid tokens to `open_tsa_checkpoint`, and produce a valid `TsaAttestedCheckpoint` with `T_ckpt > merge_deadline` — **falsely framing an honest operator for censorship** unless O9a evaluates against canonical logged tokens (or allows the operator's earliest valid token set to refute a late set).

### Concrete API recommendations for the `rpl-tlog` integration PR

1. **Encapsulate `TsaAttestedCheckpoint` like `CosignedCheckpoint`:**
   - In `REPORT.md` §7, `TsaAttestedCheckpoint` has `pub checkpoint` and `pub attestations`. Make all fields **private** (with getters, matching `crates/rpl-tlog/src/witness.rs:441-451`) so callers cannot construct an unverified `TsaAttestedCheckpoint` directly.
   - Include `genesis_pin`, `binding`, `log_algorithms`, `note`, and (optionally) `failures` so `TsaAttestedCheckpoint` carries the same audit metadata and genesis-binding guarantees as `CosignedCheckpoint`.
2. **Seal `AttestedTimes`:**
   - Seal the `AttestedTimes` trait (`mod sealed { pub trait Sealed {} }`) so only `CosignedCheckpoint` and `TsaAttestedCheckpoint` implement it; otherwise any caller can pass arbitrary timestamps to `committed_before` / `checkpoint_time`.
   - Ensure both `committed_before` (`T_late = max`) and `checkpoint_time` (`T_ckpt = t_{⌊(m−1)/2⌋}`) return `None` when `attestation_times_ms()` is empty (protecting against a `CosignedCheckpoint` opened with `k = 0` during the TSA phase).
3. **Define a canonical token-selection rule from the log:**
   - Specify in `SPEC.md` / `rpl-tlog` which logged TSA token records belong to checkpoint `S` and in what order: e.g., collect TSA token records targeting `S` in **strict log-entry index order** (from the log itself, not arbitrary out-of-band slices) within a defined rule (such as all tokens in the first subsequent seal containing at least `k_tsa` distinct authorities for `S`, or scanning in log order up to the first `k_tsa` distinct valid authorities? Note: feeding in log-entry order ensures `rpl_tsa::attestations()`'s first-valid-per-authority rule picks the *earliest logged* token per authority, immune to later re-querying).
   - For O9a specifically, ensure an accusation against an entry cannot succeed if a valid `k_tsa`-attested checkpoint including that entry exists with `T_ckpt ≤ merge_deadline` (even if someone later obtains late TSA tokens for the same checkpoint).
4. **Apply full `WitnessPolicy::open` note checks inside `open_tsa_checkpoint`:**
   - Enforce `MAX_BODY_LEN`, `CheckpointText::from_bytes`, empty-tree `EMPTY_HASH` invariant, `origin` equality, and at least one valid kind-1 composite log signature before computing `rpl_tsa::checkpoint_imprint(cp.origin, cp.size, &cp.root)` (which correctly hashes only the first three lines, ignoring any extension lines).
   - Enforce `self.bootstrap == BootstrapPhase::TimestampAuthority` (and, once `ParamChange` lands, `cp.size < cutover_size` so TSA-only checkpoints are rejected post-cutover).
5. **Deduplication:** Confirm `REPORT.md` §7's note to deduplicate logged tokens by `(checkpoint_size, authority_name)` (never by token hash), because unsigned CMS fields (`certificates` order, extra certs, `unsignedAttrs`, `NULL` vs absent params, ECDSA `s ↔ n − s`) are malleable.

---

## Views on the Report's Open Questions (`REPORT.md` §8)

1. **Pin churn on certificate rotation (`§8.1`):**
   **Choose option (a): allow multiple pinned certificate hashes per authority name, still counted at most once per name.**
   Public TSAs rotate leaves frequently (Microsoft: 1 year; IdenTrust: ~15 months; DigiCert/GlobalSign name leaves by year/month). Accepting churn (c) risks liveness drops during `P_param_delay` whenever a TSA rotates unexpectedly; pinning an issuing CA with X.509 path validation (b) breaks the spec's simple trust-anchor model and drags in path validation, name constraints, and revocation complexity. Option (a) fits the current trust model cleanly, lets the operator pre-stage replacement certs before rotation, and only needs a small cap per authority (e.g., ≤ 4 pins) plus global uniqueness of pins across *different* authority names — together with M1's fix so `attestations()` deduplicates by `authority_name`.

2. **Operator independence (`§8.2`):**
   **Require distinct operating organisations in `SPEC.md` §7.2 / Appendix A (`P_tsa_list`), and enforce it operationally at genesis / `ParamChange` review (not via brittle X.509 `O=` heuristics in code).**
   Putting DigiCert + QuoVadis (DigiCert Switzerland AG) or Sectigo + Sectigo Qualified + Entrust (which serves Sectigo's signer) into `P_tsa_list` violates `A-tsa`, because one organisation or legal compulsion can control multiple slots of `P_k_tsa`. Code cannot reliably detect corporate ownership from leaf pins or differing subsidiary `O=` strings (`DigiCert, Inc.` vs `DigiCert Switzerland AG`). With 6 independent D51 organisations confirmed in `REPORT.md` §3 (DigiCert, Sectigo, GlobalSign, Microsoft, Certum/Asseco, IdenTrust), `P_tsa_list` should list at most one endpoint per organisation (e.g., 5–6 organisations with `P_k_tsa = 3` or `4`), and the genesis documentation should record each entry's legal operator and URL for external audit.

3. **The two strict-DER tolerances (`§8.3`):**
   **Confirm both tolerances as appropriate**, once the unintended third tolerance in `RSASSA-PSS-params` (M3) is closed.
   - Tolerating unsorted `SignedData.certificates` is unavoidable for real-world interop (8/11 public TSAs send chain order) and has zero security impact because `certificates` is unsigned and the signer cert is bound by both the SHA-256 pin and `ESSCertID(v2)`.
   - Tolerating explicit `critical FALSE` on `TSTInfo` extensions is safe because `TSTInfo` is covered by `message-digest` and the authority's signature, so no attacker can alter it undetected; keeping it preserves compatibility with Sectigo Qualified and similar eIDAS TSAs.

4. **Accuracy versus `P_clock_skew` (`§8.4`):**
   **Fold the maximum accuracy of `P_tsa_list` into `A-tsa` and `P_clock_skew` in `SPEC.md`, rather than adding per-token `accuracy` into `T_ckpt`/`T_late` arithmetic.**
   Three compliant authorities (DigiCert, Sectigo, IdenTrust) omit `accuracy` from their tokens altogether (leaving it to their CPS), so per-token `accuracy` cannot be relied on uniformly, and keeping `T_ckpt`/`T_late` arithmetic identical between witnesses and TSAs keeps O23 clean. Explicitly state in `SPEC.md` §7.2 / `A-tsa` that an honest authority's `genTime` is within `P_clock_skew` of true time *including* its clock accuracy (up to 1 s for GlobalSign/Certum/QuoVadis/Microsoft), and choose `P_clock_skew` comfortably larger than 1 s (e.g., ≥ 5–10 s).

5. **`cms = "=0.3.0-rc.2"` release candidate (`§8.5`):**
   **Acceptable for this initial 0.1.0 internal crate, but prefer replacing `cms` with local `der`-derived structs before any crates.io publish or production cut.**
   Because `SignedData` is already defined locally in `src/asn1.rs`, inlining the remaining ~80 lines of CMS types eliminates the exact RC pin, removes an RC crate from the security-critical dependency tree, and avoids `cms`'s `SignerIdentifier::value_cmp` sorting overhead.

6. **RSA moduli above 8192 bits (`§8.6`):**
   **Keep `rsa`'s 8192-bit ceiling.** No public TSA uses keys above 4096 bits, and capping modulus size at 8192 bits is a desirable CPU-DoS bound. Simply note the 8192-bit upper limit in `src/lib.rs` / `src/algorithm.rs` docs alongside `MIN_RSA_BITS = 3072`.

---

## Verdict

**Request changes.** The cryptographic verification core and D51 enforcement are solid, with **0 blockers**, but **M1** (same-name authority double-counting in `attestations()`), **M2** (input size caps against OOM / `SignerInfos` sorting DoS), **M3** (rejecting explicit non-DER DEFAULTs in `RSASSA-PSS-params`), and **M4** (missing negative tests for PSS, algorithm mismatches, `CMSAlgorithmProtection`, `issuerSerial`, and `TSTInfo` edge cases) should be fixed before merging.

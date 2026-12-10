# Confirmation Review: `rpl-tsa` 0.1.0 after fix round 1

All four majors (**M1–M4**) and all eight minors (**m1–m8**) from `review/REVIEW.md` are cleanly resolved, with no regressions. All five workspace bar commands (`cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features` — 53 tests in `rpl-tsa`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, and `cargo build --target wasm32-unknown-unknown -p rpl-tsa`) pass offline against the refreshed vendored tree, and zero release-candidate dependencies remain in the normal dependency tree.

**Verdict: Approve** (0 blockers, 4 non-blocking minors).

---

## Round-0 Findings Verification

| ID | Resolution | Verified in |
|---|---|---|
| **M1** | `PinnedAuthority::cert_sha256s(&self) -> &[[u8; 32]]` implemented for `(N, [u8; 32])`, `(N, Vec<[u8; 32]>)`, and `&T`; `validate_authorities()` enforces `MAX_AUTHORITIES`, non-empty pins, `MAX_PINS_PER_AUTHORITY` per entry and across all entries with the same name, and rejects any pin under two different names; `attestations()` deduplicates by `authority_name`. | `src/verify.rs:43-128, 246-249, 458-470`; `tests/negative.rs::one_authority_by_name_with_several_pins`, `invalid_authority_lists` |
| **M2** | `pub mod limits` bounds token/response/out-of-band-cert byte lengths before any decode, bounds every CMS/RFC 3161 collection during decode via `cms::Bounded<T, MAX, SET>`, and caps `attestations()` at `MAX_TOKENS = 256`. No untrusted CMS SET OF is sorted. | `src/limits.rs:1-60`; `src/cms.rs:34-73`; `src/verify.rs:205-212, 395, 462-465`; `tests/negative.rs::byte_limits`, `count_limits`, `signer_count_zero_and_too_many` |
| **M3** | `pss_params()` rejects explicit `trailerField = 1` and `saltLength = 20` with `TsaError::NotCanonical`; any other `trailerField` stays `Disallowed::PssParameters`; RFC 4055 salt lengths (including 0) are documented. | `src/algorithm.rs:403-424`; `tests/negative.rs::pss_explicit_defaults_are_not_der` |
| **M4** | `tests/negative.rs` adds 19 tests covering PSS bad params and explicit defaults, algorithm mismatches, P-384 + SHA-512 positive verification, `CMSAlgorithmProtection`, `issuerSerial` and `ESSCertIDv2` hashes/params, signed-attribute errors, unsorted signed attributes, `TSTInfo` errors, `Accuracy` bounds, `SignerCount(0)` / too many, and `AmbiguousSigner`. | `tests/negative.rs:1-716`; `tests/common/mod.rs` |
| **m1** | `cms = "=0.3.0-rc.2"` removed from `Cargo.toml` / `Cargo.lock` and replaced by local `src/cms.rs`. `cargo tree -p rpl-tsa -e normal` has no RC/prerelease crates. | `Cargo.toml:12-22`; `src/cms.rs:1-187` |
| **m2** | `matches_sid()` treats malformed/repeated SKI extensions on candidate certificates as non-match so an unrelated chain cert cannot abort SKI lookup. | `src/verify.rs:557-568`; `tests/negative.rs::malformed_ski_on_another_certificate` |
| **m3** | `token_from_response()` checks `token.tag() == Tag::Sequence`. | `src/verify.rs:410-416`; `tests/negative.rs::response_token_must_be_a_sequence` |
| **m4** | `ESSCertIDv2` runs `digest_algorithm(alg)?` before rejecting `HashAlgorithm::Sha256` as `NotCanonical`. | `src/verify.rs:689-697`; `tests/negative.rs::issuer_serial_must_match` |
| **m5** | Error strings updated to `"must be absent or NULL"`; `MAX_RSA_BITS = 8192` exported and `id-RSASSA-PSS` SPKI rejection documented. | `src/algorithm.rs:55, 203-213, 292, 306`; `src/lib.rs:32-34, 100`; `README.md:30-32` |
| **m6** | `same_unsigned()` returns `false` when `expected.is_empty()`. | `src/verify.rs:506-509`; `tests/negative.rs::empty_nonce_matches_nothing` |
| **m7** | Duplicate verification cost documented on `attestations()` and bounded by `MAX_TOKENS`. | `src/verify.rs:441-445` |
| **m8** | `xxd` listed in `tests/fixtures/README.md` and `gen.sh`; empty `statusString` and empty `TSTInfo.extensions` rejected as `Malformed`. | `tests/fixtures/README.md:21`; `tests/fixtures/local/gen.sh:2`; `src/verify.rs:341-347, 397-407` |

---

## Audit of the Four Focus Areas

1. **Local CMS structs (`crates/rpl-tsa/src/cms.rs`):**
   - `ContentInfo`, `SignedData`, `EncapsulatedContentInfo`, `SignerInfo`, `Attributes`, `Attribute`, `SignerIdentifier`, and `IssuerAndSerialNumber` match RFC 5652 tags and modes accurately.
   - `der`'s `ContextSpecific::decode_implicit` enforces the constructed bit from `T::TAG.is_constructed()`, so `[0] IMPLICIT` / `[1] IMPLICIT` on `Bounded` (`certificates`, `crls`, `signed_attrs`, `unsigned_attrs`) require constructed tags (`0xA0`/`0xA1`), while `SignerIdentifier::SubjectKeyIdentifier(OctetString)` requires primitive `0x80`, and `EncapsulatedContentInfo.econtent: Option<OctetString>` requires primitive `0x04` inside `[0] EXPLICIT`.
   - `ErrorKind::Overlength` on the decode path is only raised by `Bounded::decode_value` (`der`'s `Header::decode` converts length-header `Overlength` into `ErrorKind::Length`), so mapping `Overlength => TsaError::TooMany(what)` in `src/error.rs:217` does not misclassify malformed length headers.
   - `SignedData.certificates` as `Bounded<Any, MAX_CERTIFICATES, false>` followed by `decode_strict(&der, "certificate")` for every `Tag::Sequence` entry preserves strict DER checking on all X.509 certificates while allowing non-certificate `CertificateChoices` (e.g. attribute certs) without failing decode.

2. **One-pass DER-order checks (`crates/rpl-tsa/src/cms.rs:48-73`):**
   - `Bounded::decode_value` checks `items.len() == MAX` *before* decoding the `(MAX + 1)`-th element, bounding decode work strictly at `MAX`.
   - For `SET = true`, comparing `previous > encoding.as_slice()` on each element's canonical DER encoding is exact for X.690 §11.6: because DER TLV encodings are prefix-free, two distinct valid encodings always differ before either ends, so byte-slice comparison equals zero-padded octet-string ordering.
   - Coupled with `decode_strict(&signed_data_der, "SignedData")`, `signed_attrs.to_der()` at `src/verify.rs:266` is guaranteed to re-encode the exact received `signedAttrs` content bytes under tag `0x31` (RFC 5652 §5.4).
   - No untrusted CMS SET OF is sorted anywhere; the only remaining sorts are `x509-cert`'s RDN `SetOfVec` inside certificates/`tsa` names, bounded by `MAX_CERTIFICATE_LEN` / `MAX_TOKEN_LEN` and using `der 0.8.3`'s `O(n log n)` introsort (documented in `src/limits.rs:8-10`).

3. **Multi-pin `PinnedAuthority`, `validate_authorities()`, and counting by name (`crates/rpl-tsa/src/verify.rs:43-128, 451-476`):**
   - `validate_authorities()` runs before decoding on every `verify_token*` and `attestations()` call. It symmetrically prevents any pin from appearing under two different names, caps pins both per entry and deduplicated across entries sharing a name at `MAX_PINS_PER_AUTHORITY = 4`, rejects zero-pin entries, and caps list length at `MAX_AUTHORITIES = 64`.
   - Because each pin belongs to at most one name and `attestations()` deduplicates by `authority_name`, no authority can be double-counted whether its rotation pins live in one entry or across multiple entries.

4. **Strict-DER tolerances:**
   - Confirmed: closing `RSASSA-PSS-params` explicit DEFAULTs (M3) leaves **only** the two documented tolerances — unsorted `SignedData.certificates` (unsigned; signer cert bound by pin + `ESSCertID(v2)`) and explicit `critical FALSE` on `TSTInfo` extensions (signed inside `eContent`).

---

## Blockers

None.

---

## Minors (Non-Blocking)

1. **`CMSVersion` range relaxed from `0..=5` to `u8`**
   - **Where:** `crates/rpl-tsa/src/cms.rs:116, 150`.
   - **Issue:** Replacing `cms::content_info::CmsVersion` with `version: u8` accepts `SignedData.version` and `SignerInfo.version` values `6..=255` (RFC 5652 §10.2.5 defines `v0(0)..=v5(5)`). Harmless because the field is unsigned and unused in verification.
   - **Fix:** Check `if signed_data.version > 5` and `if signer.version > 5` (returning `TsaError::Malformed`) in `verify_token_with_certificates`, or decode into a small `CmsVersion` enum (`0..=5`).

2. **Non-`Certificate` entries in `SignedData.certificates` accept arbitrary tags**
   - **Where:** `crates/rpl-tsa/src/verify.rs:531-536`.
   - **Issue:** `if choice.tag() == Tag::Sequence` skips any non-`SEQUENCE` TLV (such as `NULL` or `INTEGER`), rather than only RFC 5652 §10.2.2's constructed context-specific tags `[0]`..=`[3]`. Harmless (unsigned field).
   - **Fix:** Reject tags other than `Tag::Sequence` and constructed `Tag::ContextSpecific { number: 0..=3, constructed: true }` with `TsaError::Malformed { what: "CertificateChoices", .. }`.

3. **`validate_authorities()` allows an empty authority name `""`**
   - **Where:** `crates/rpl-tsa/src/verify.rs:94-102`.
   - **Issue:** An authority with `name() == ""` passes `validate_authorities()` (not a security issue since `rpl-tlog` rejects empty names and identical `""` names collapse conservatively, but empty names are nonsensical).
   - **Fix:** Add `if a.name().is_empty() { return Err(TsaError::InvalidAuthorities("an authority has an empty name")); }` at the start of the loop in `validate_authorities()`.

4. **Empty `SET`/`SEQUENCE` accepted on ignored/unrecognized CMS fields**
   - **Where:** `crates/rpl-tsa/src/cms.rs:120-123, 157-158, 169`.
   - **Issue:** Empty `certificates` (`A0 00`), `crls` (`A1 00`), `unsigned_attrs` (`A1 00`), or empty `values` (`31 00`) on an unrecognized attribute are accepted (RFC 5652 defines `UnsignedAttributes` and `Attribute.attrValues` as `SIZE (1..MAX)`). Completely harmless; all recognized signed attributes already require `values.len() == 1`, and empty `signed_attrs` is rejected at `verify.rs:600`.
   - **Fix:** Optional — add a `NON_EMPTY: bool` const generic (or explicit `.is_empty()` checks) on `Bounded` if strict RFC 5652 `SIZE (1..MAX)` enforcement is wanted on ignored fields too.

---

## Verdict

**Approve.** Every finding from Round 0 is properly fixed and tested, the new local `src/cms.rs` and one-pass bounded SET decoding are clean and sound, and no blockers or regressions were introduced. Ready to merge `rust/rpl-tsa`.

# Fix round 1 (Neon's review: 0 blockers, 4 majors, 8 minors, all accepted)

The branch `rust/rpl-tsa` was pushed at `0ec4d86`. It still sits on main `92ded4e`. Main has since moved to `1c7113a` (PR #8, SPEC v0.3.3), but that PR touches only spec and docs files, so it doesn't conflict with this branch; I did not rebase.

| Commit | What |
|---|---|
| `10d1887` | Housekeeping: `git rm review/FIX-REPORT.md`. It was byte-identical to `docs/reviews/spec-v0.3.2/neon-fix-report.md`. |
| `e2ced83` | Source: M1, M2, M3, m1–m7, and the code half of m8 |
| `1c4a30e` | Tests: M4, plus tests for M1, M2 and the minors (new `tests/negative.rs`, 19 tests; builder overrides in `tests/common/mod.rs`) |
| `0ec4d86` | Docs: crate README, CHANGELOG, fixtures README and `gen.sh` (m8: `xxd`) |

The source changes are in one commit because M1, M2 and m1 all reshape `src/verify.rs` together, and splitting them would have left commits that don't build. The commit message maps each finding.

## Finding → change → tests

| Finding | Change (`crates/rpl-tsa/src`) | Tests |
|---|---|---|
| **M1** several pins per name | **`PinnedAuthority`:** `fn cert_sha256s(&self) -> &[[u8; 32]]` replaces `cert_sha256`. It is implemented for `(N, [u8; 32])`, `(N, Vec<[u8; 32]>)` and `&T`. A token counts for an authority if its signer certificate matches **any** pin. **`attestations()`:** dedups by `authority_name`. **New `pub fn validate_authorities`:** rejects an authority with no pins, more than `MAX_PINS_PER_AUTHORITY = 4` pins on one entry or across all entries with one name, one pin under two different names, and more than `MAX_AUTHORITIES = 64` entries. Every verification function calls it, and `attestations()` fails every token if the list is invalid. **Docs:** `rpl-tlog`'s genesis currently supplies one pin per authority; multi-pin genesis entries await the CTO's ruling. | `negative::one_authority_by_name_with_several_pins` (two entries under one name, and one entry with two pins), `negative::invalid_authority_lists` |
| **M2** input caps | New `pub mod limits`. **Checked before any decoding:** `MAX_TOKEN_LEN = 65_535` (= `rpl-tlog`'s `MAX_ENTRY_LEN`); `MAX_RESPONSE_LEN` = that + 4096; out-of-band certificates at most 16 × 16 KiB; `attestations()` verifies at most `MAX_TOKENS = 256` tokens, and later ones get `TooMany("tokens")`. **Collection caps:** every SET OF and SEQUENCE OF decodes into `cms::Bounded<T, MAX, SET>`, with 16 certificates, 16 CRLs, 4 `SignerInfo`s, 4 digest algorithms, 32 attributes, 4 values per attribute, 16 `ESSCertID`s, 16 `TSTInfo` extensions and 16 status strings. **No sorting:** a SET OF is checked to be in DER order in one linear pass, so nothing with an untrusted count is sorted. The only remaining sorts are `x509-cert`'s RDN SETs inside a certificate or `tsa` name, bounded by the byte caps and documented in `limits.rs`. **New errors:** `TooLarge { what, len, max }`, `TooMany(&str)` and `InvalidAuthorities(&str)`. | `negative::byte_limits`, `negative::count_limits` (17 certificates, 33 attributes, 100 packed `SignerInfo`s, 258 tokens), `negative::signer_count_zero_and_too_many` |
| **M3** PSS explicit DEFAULTs | `pss_params` now returns `NotCanonical` for an explicit `trailerField 1` or `saltLength 20`, and `Disallowed::PssParameters` for a trailer other than 1. Any salt length RFC 4055 allows, including 0, is accepted and documented. Only the two documented tolerances remain; the README lists the explicit DEFAULTs that are rejected. | `negative::pss_explicit_defaults_are_not_der` |
| **M4** negative tests | The builder gains `digest_alg`/`sig_alg` overrides, `extra_attrs`/`attrs`/`unsorted_attrs`, a fully specified `SigningCert::V2With { hash_alg, hash, issuer_serial }`, `Key::P384Sha512`, `tst_custom` and `attr`. | `negative::pss_parameters` (absent, SHA-1 defaults, MGF1 default, MGF1 ≠ hash, non-MGF1, trailer 2, SHA-1, PSS hash ≠ digest), `negative::algorithm_mismatches` (sha384WithRSA over SHA-256, RSA alg with P-384 key, ECDSA alg with RSA key, Ed25519, SHA-1 digest, ECDSA with params), `negative::p384_with_sha512_verifies`, `negative::cms_algorithm_protection` (valid; digest, signature or absent-signature mismatch; mac present), `negative::issuer_serial_must_match` (wrong issuer, wrong serial, two GeneralNames; SHA-384 v2 accepted; SHA-1 v2 disallowed), `negative::signed_attribute_errors` (content-type missing, wrong, repeated or multi-valued; message-digest missing; empty set), `negative::unsorted_signed_attributes_are_not_der`, `negative::tst_info_errors` (version 2, SHA-384 imprint algorithm, critical extension, non-critical and explicit-FALSE accepted, empty extensions), `negative::accuracy_range` (999 accepted; 0 and 1000 rejected), `negative::signer_count_zero_and_too_many`, `negative::ambiguous_signer` |
| **m1** `cms` RC pin | `src/cms.rs` defines `ContentInfo`, `SignedData`, `EncapsulatedContentInfo`, `SignerInfo`, `SignerIdentifier`, `IssuerAndSerialNumber`, `Attribute` and `Bounded`. That is 108 lines of code, under the ~150 budget. `eContent` is now typed `OctetString`. `certificates` is `[0] IMPLICIT` `Bounded<Any>`: `Certificate` choices are strictly decoded and the others are skipped, so attribute certificates no longer fail the decode. The `cms` dependency is removed. | all existing tests (unchanged results) |
| **m2** SKI on an unrelated certificate | `matches_sid` treats a malformed or repeated SKI as "no match" | `negative::malformed_ski_on_another_certificate` |
| **m3** response token tag | `token_from_response` requires the token to be a SEQUENCE | `negative::response_token_must_be_a_sequence` |
| **m4** ESSCertIDv2 order | `digest_algorithm(alg)?` runs first, so bad parameters give `AlgorithmMismatch`; only then is SHA-256 rejected as `NotCanonical` | `negative::issuer_serial_must_match` (last case) and `local::signing_certificate_attribute` |
| **m5** messages and docs | Messages now read "absent or NULL". Rejecting `id-RSASSA-PSS` SPKI is documented (fail closed), and `MAX_RSA_BITS = 8192` is exported and documented. | n/a |
| **m6** empty nonce | `same_unsigned` returns false when the expected nonce is empty | `negative::empty_nonce_matches_nothing` |
| **m7** duplicate cost | `attestations()` docs say duplicates are still fully verified, so invalid tokens are always reported. Callers should bound the input, and `MAX_TOKENS` enforces a bound. | `negative::count_limits` |
| **m8** `xxd` and SIZE (1..MAX) | `xxd` is listed in the fixtures README and in `gen.sh`. Empty `statusString` and empty `TSTInfo.extensions` are now `Malformed`. | `negative::response_token_must_be_a_sequence`, `negative::tst_info_errors` |

## The five bar commands (after the fix round)

| Command | Result |
|---|---|
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| `cargo test --workspace --all-features` | pass. rpl-tsa now has **53 tests**: 5 unit, 22 local, 19 negative, 4 public, 3 fuzz. |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` | pass |
| `cargo build --target wasm32-unknown-unknown -p rpl-tsa` | pass |

`cargo +1.88 test -p rpl-tsa` also passes. The normal dependency tree no longer contains any release candidate. Direct dependencies: `base64`, `der`, `p384`, `rsa`, `sha1`, `sha2`, `spki`, `thiserror` and `x509-cert`.

## Proposed integration API: constraints from Neon's review §9 (for the later `rpl-tlog` PR; not implemented here)

These replace or extend §7 above:

1. **Canonical token selection.** A seal's TSA attestations are the tokens **logged** for that checkpoint, taken in **log-entry order**, keeping the first valid token per authority. That is exactly `rpl_tsa::attestations(logged_tokens_in_log_order, …)`. **Tokens supplied out of band must never decide `T_ckpt`, `T_late` or O9a.** Public TSAs are stateless, so anyone can fetch a late token over an old checkpoint's imprint. Caller-supplied token slices would let two verifiers compute different `T_ckpt`/`T_late` values for one checkpoint, and would let an accuser fabricate a late `T_ckpt` to frame an honest operator under O9a. The selection rule (which logged records belong to checkpoint `S`, and how far to scan) must be pinned in SPEC/`rpl-tlog`. For O9a, an accusation must fail if any valid `k_tsa`-attested checkpoint containing the entry has `T_ckpt ≤ merge_deadline`.
2. **`TsaAttestedCheckpoint` is encapsulated like `CosignedCheckpoint`.** All fields are private with getters, so callers can't construct an unverified one. It carries the same audit metadata: genesis pin, binding, log algorithms, note and (optionally) the failures.
3. **`AttestedTimes` is sealed** (`mod sealed { pub trait Sealed {} }`), so only `CosignedCheckpoint` and `TsaAttestedCheckpoint` implement it. `committed_before` (`T_late` = max) and `checkpoint_time` (`T_ckpt` = `t_{⌊(m−1)/2⌋}`) return `None` when there are no attestation times. That guards, for example, against a `k = 0` `CosignedCheckpoint` in the TSA phase.
4. **`open_tsa_checkpoint` applies every `WitnessPolicy::open` note check** before computing `rpl_tsa::checkpoint_imprint(origin, size, root)`:
   - `MAX_BODY_LEN`;
   - `CheckpointText::from_bytes`;
   - the empty-tree `EMPTY_HASH` invariant;
   - origin equality;
   - at least one valid kind-1 composite log signature;
   - `bootstrap == TimestampAuthority`;
   - once `ParamChange` lands, `size < cutover_size`.
5. **Deduplicate by `(checkpoint size, authority name)`, never by token hash.** Unsigned CMS fields are malleable: certificate order, extra certificates, unsigned attributes, NULL versus absent parameters, and ECDSA `s ↔ n − s`.
6. **`rpl-tlog` implements `rpl_tsa::PinnedAuthority` for `genesis::TimestampAuthority`** with `cert_sha256s` returning `core::slice::from_ref(&self.cert_hash)` until the genesis format decides whether to allow several pins. `rpl-tlog`'s genesis validation can call `rpl_tsa::validate_authorities` as well.
7. **The bound in §9 (from O23).** With `2·f_tsa < P_k_tsa`, `T_ckpt` stays within `[min_honest, max_honest]` of the attached honest tokens. The bound says nothing about *which* honest tokens are attached, which is why rule 1 is needed.

## Neon's answers to the round-0 open questions (recorded; the rulings are the CTO's)

1. **Pin churn:** option (a), several pins per name, at most 4, unique across names. Implemented in `rpl-tsa` (M1); the genesis format is still open.
2. **Operator independence:** require distinct organisations in SPEC §7.2 / Appendix A for `P_tsa_list`, enforced at genesis and `ParamChange` review, not in code. Record each entry's legal operator and URL.
3. **The two strict-DER tolerances:** confirmed. The third (PSS DEFAULTs) is closed by M3.
4. **Accuracy:** fold the largest accuracy into A-tsa and `P_clock_skew` (suggested ≥ 5–10 s) rather than into the `T_ckpt`/`T_late` arithmetic.
5. **`cms` RC:** replaced (m1).
6. **RSA > 8192:** keep the ceiling. It is now documented as `MAX_RSA_BITS`.

## Still open for the CTO

- Whether a genesis `TimestampAuthority` may carry several pins (format change in `rpl-tlog`).
- The distinct-organisation rule for `P_tsa_list` (SPEC text).
- The `P_clock_skew` floor relative to TSA accuracy (SPEC text).
- The canonical logged-token selection rule and its O9a refutation (SPEC + `rpl-tlog`).

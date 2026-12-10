# Review: `rpl-tsa` 0.1.0, RFC 3161 timestamp-token verification (branch `rust/rpl-tsa`)

This is a new crate, `crates/rpl-tsa`, plus CI. The brief is in `review/BRIEF.md` and the builder's report in `review/REPORT.md`. See the diff with `git diff origin/main`. Every dependency is vendored in `review/vendor/`. Use `cargo --config review/vendor-config.toml ... --offline`; the toolchain is at `/opt/homebrew/opt/rustup/bin` and `~/.cargo/bin`.

The spec context is `SPEC.md` §7.2 (the Attestations and Granularity bullets, and `T_ckpt`/`T_late`; v0.3.3 also judges O9a on the median `T_ckpt`), §7.5, §21 and D48–D51. In the TSA phase, each seal's time comes from at least `P_k_tsa ≥ 3` distinct pinned authorities. A forged or misattributed token directly corrupts `T_ckpt`/`T_late`, and so O3 (beacon unpredictability) and O9a (attributable censorship).

Review it as an adversary would. Could someone get a token accepted that:
- wasn't issued by the pinned authority;
- attests a different imprint;
- carries a `genTime` the signature doesn't cover;
- counts one authority twice?

Could malformed input panic or exhaust memory?

Check in particular:
1. **The CMS SignedData path.**
   - SignerInfo matching (issuerAndSerialNumber or SKI) against the pinned certificate.
   - Signed-attribute re-encoding: does the signature cover a SET OF built from the exact received bytes?
   - message-digest over eContent.
   - ESSCertID/ESSCertIDv2 binding, including its issuerSerial when present.
   - Algorithm agreement: digest algorithm, signature algorithm, the key type and the hash.
2. **The D51 allow-list.**
   - RSA ≥ 3072, with PKCS#1 v1.5 or PSS. For PSS, check the parameter validation: MGF1 hash, salt length, trailer field.
   - P-384 ECDSA.
   - Are SHA-1, MD5, small RSA and P-256 rejected everywhere they could enter, including inside PSS parameters?
3. **The certificate checks.**
   - EKU exactly timeStamping, and critical.
   - Key usage.
   - Validity covering `genTime`.
   - The pin over the DER certificate.
4. **TSTInfo.** Version, imprint algorithm and value, nonce, and the `genTime` parsing and flooring. Look for fractional seconds, `Z` handling, pre-1970 dates and overflow.
5. **The two strict-DER tolerances** (certificate SET order, and an explicit `critical FALSE`). Confirm neither lets signed bytes change undetected, and that no other non-DER input is accepted.
6. **`attestations()`.** It counts distinct authorities. Can two pins, or two names, collapse or split incorrectly?
7. **Robustness.** Size caps, the fuzz-style tests, and unbounded allocations. The `cms` crate is pinned at a release candidate; are there any RustSec advisories against any dependency?
8. **Test fixtures.** Are the regeneration commands reproducible? Does a committed fixture contain anything that shouldn't be public?
9. **The integration API** proposed in REPORT.md §7. Is it sound for the later `rpl-tlog` PR? In particular, can the operator choose which tokens to attach so as to bias the median `T_ckpt`, and does the spec's `2·f_tsa < P_k_tsa` cover that?
10. **The report's open questions.** Give your view on each, especially pin churn (several pins per authority) and operator independence (one company running several endpoints).

Write `review/REVIEW.md`:
- blockers (B), majors (M) and minors (m), each with the file and line and a concrete fix;
- your views on the open questions;
- a verdict.

You may run the tests. Commit only `review/REVIEW.md`.

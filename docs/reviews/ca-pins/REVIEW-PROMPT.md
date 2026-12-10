# Review: issuing-CA pins for timestamp authorities (branch `rust/ca-pins`, head `ebbc0e9`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD`; `origin/main` is `c416c33`. The range includes a merge of main (`687df69`, the publisher Worker, which you reviewed); look at the merge only for how conflicts were resolved. It contains `rpl-tsa` 0.1.2, `rpl-tlog` 0.5.1 (genesis format 3), `rpl-publisher` 0.2.2, `rpl-ops` 0.2.0 and `rpl-log-worker` 0.4.1.

The brief is `review/CAPIN-BRIEF.md` and the builder's report is `review/capin-report.md`; the brief's local sample paths aren't in this clone, but the committed samples are (`crates/rpl-tsa/tests/fixtures/samples/`). Read SPEC.md §7.2 (Attestations), §7.8 (Genesis), §21 ("Classical timestamp authorities") and the D51, D55 and D56 rows.

**Background.** D56 pinned each authority by one to four SHA-256 hashes of its **signing (leaf) certificate**. Sampling the six production authorities showed that leaves rotate often (Microsoft served three per-HSM leaves in two days) and expire in 1–2 years, while post-genesis `ParamChange` doesn't exist yet. The CTO's ruling (2026-12-10): follow accepted best practice. *The orchestrator's reading:* pin each authority's **issuing CA**, one level only, with RFC 3161 §2.3's leaf profile, and every leaf constraint applied to the exact certificate the `SignerInfo`'s `sid` identifies (the lesson of CVE-2026-39984, where sigstore's timestamp-authority checked the wrong certificate in the bag).

**Check:**
1. **Trust-rule soundness** (`crates/rpl-tsa/src/verify.rs`, `algorithm.rs`). Can a token count for an authority when:
   - its signer isn't directly issued by a pinned CA (a two-level chain, a sibling CA with the same subject, a cross-signed or re-issued CA, a CA only supplied out of band);
   - the signer fails the leaf profile (EKU missing, non-critical, extra; a CA; a weak key; outside its validity at `genTime`);
   - the pinned CA fails its own checks (not a CA, no `keyCertSign`, a weak key, outside its validity, a signature algorithm off the allowlist, `signatureAlgorithm` ≠ `tbsCertificate.signature`);
   - some other certificate in the bag satisfies a constraint the signer doesn't (the CVE-2026-39984 shape)?
   Is the signature over `S`'s `tbsCertificate` checked on the exact signed bytes (strict DER, no re-encoding gap)? Are the RSA and ECDSA verifications correct (hash per algorithm, PKCS#1 v1.5 padding, P-384 with SHA-384, DER signature decoding)?
2. **Counting.** Can one token count for two authorities, or one authority count twice? Assess `AmbiguousAuthority` and its order relative to the validity filter, and the config-time refusal of repeated pins.
3. **Format 2/3 compatibility** (`crates/rpl-tlog`). Format-2 genesis bytes must still decode with leaf-pin meaning; new genesis bytes are format 3; `WitnessPolicy` and the seal-record verification pick the rule from the genesis; `policy_digest()` binds the pin kind. Is there any path where a format-2 genesis is checked with CA semantics or vice versa (the scanner, `check_for_append`, the publisher's `tokens.rs`, the publisher Worker's `verify_tip`)?
4. **The engine surface.** `TileSet`, `ClientState`, `WitnessPolicy` (especially `from_parts`), `TileError` and the `rpl_sig` re-export must have no breaking change (default features off). Verify.
5. **The builder's open questions** (report §8). Give a recommendation on each, especially: 1 (is 0.5.1 honest, or should `rpl-tlog` be 0.6.0, given that `Genesis::new` now emits different bytes and `policy_digest` values changed?), 5 (`rpl-ops` JSON `pins` → `ca_pins`, the old field refused), and 7 (should the issuer's EKU, `pathLenConstraint` or AKI/SKI be checked as defence in depth, without breaking the six real authorities?).
6. **Fixtures and tests.** Are the TEST-ONLY chains generated reproducibly (`gen.sh`), and do the negative tests fail for the intended reason (not an earlier, unrelated check)? Do the real-token tests prove that each of the six real tokens verifies only under its own CA pin? Is the record budget test using real token bytes?
7. **Public-repo hygiene.** No private keys except TEST-ONLY fixtures; no local paths.

You may run `cargo test -p rpl-tsa -p rpl-tlog -p rpl-ops --all-features` in this clone (toolchain: `/opt/homebrew/opt/rustup/bin` and `~/.cargo/bin`). Don't run the Worker e2e or anything that opens ports; the orchestrator runs it.

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked Blocker, Major, Minor, Nit, each with file:line and a concrete fix.

Don't edit other files. Don't push.

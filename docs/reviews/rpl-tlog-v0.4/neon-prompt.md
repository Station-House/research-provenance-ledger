# Review: `rpl-tlog` 0.4.0 (branch `rust/tlog-api-v0.4`)

The brief is `review/BRIEF.md`. Its D57 part (TSA token records and windows) was **split off**, because your spec v0.3.4 review found the window rule broken; the CTO is now choosing a redesign. So review only what is on this branch. The builder's report is `review/REPORT.md`; read the "Split" section. See the diff with `git diff origin/main`. Dependencies are vendored: use `cargo --config review/vendor-config.toml ... --offline`.

What's on the branch:
- **D56:** genesis format 2. Each timestamp authority has one to four certificate pins, counted once by name. No pin appears twice anywhere in the list. Format 1 is rejected.
- **D54:** a sealed `AttestedTimes` trait, plus `checkpoint_time` (the lower-middle median `t_{⌊(m−1)/2⌋}`), `latest_time` and `committed_before` over it. `receipt_status` judges O9a on the median, `T_ckpt − 1 s > merge_deadline + skew`. New, and additive: `receipt_status_with_leaf` (the replacement case) and `local_overdue_alarm`.
- **The `tsa` feature:** default-off, and it brings in `rpl-tsa`.
- **`rpl-ops` and the worker** are updated for genesis v2.

Breaking changes are listed in CHANGELOG 0.4.0. A consensus engine depends on this crate. Its `from_parts(..., &[], 0, Unattested)` call must still compile, and its behaviour change (O9a on the median) must be documented.

Review it as an adversary would. Check:
1. **The genesis v2 encoding and validation:**
   - strict decoding;
   - pin uniqueness within and across authorities;
   - rejecting format 1;
   - the 64-authority and 4-pin caps;
   - a stable pin vector.
2. **Median correctness:**
   - the lower middle for even and odd m;
   - no attestations gives `None`;
   - the exhaustive property test is sound (does it really cover `2f < k ≤ m` with adversarial placements?);
   - checked arithmetic in the `− 1 s` and `+ skew` steps.
3. **`receipt_status` and `receipt_status_with_leaf`:**
   - the boundaries (exactly `deadline + skew + 1 s`);
   - binding checks (another log's checkpoint);
   - an inclusion proof longer than 64 hashes;
   - the replacement case can't be triggered falsely (does it verify the other leaf's inclusion against the seal?);
   - the unattested fallback is documented as non-evidence.
4. **The sealing of `AttestedTimes`:** can a downstream crate implement it or forge times?
5. **API and semver:** is anything broken that isn't listed? Is the `tsa` feature split sound, with the constants checked against `rpl-tsa` when the feature is on?
6. **Public-repo hygiene.**

Write `review/REVIEW.md`:
- blockers, majors and minors, each with the file and line and a concrete fix;
- a verdict.

You may run the tests. Commit only that file.

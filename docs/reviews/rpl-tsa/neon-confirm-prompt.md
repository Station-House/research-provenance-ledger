# Confirmation: `rpl-tsa` after fix round 1

Your review is `review/REVIEW.md`. The builder's fix report is `review/TSA-FIX-REPORT.md`; ignore `review/FIX-REPORT.md`, which belongs to an older spec round. The branch is updated, and the vendored dependencies are refreshed; the `cms` crate is now replaced by local structs.

Confirm that each finding (M1–M4, m1–m8) is resolved correctly. Look closely at four things:
- the new local CMS structs, `src/cms.rs`: are they strict and complete?
- the one-pass DER-order checks that replace the sorts;
- the multi-pin `PinnedAuthority`, with `validate_authorities()` and counting by name;
- that the two documented strict-DER tolerances remain the only ones.

Look for regressions the fixes introduced. Run the tests offline with `cargo --config review/vendor-config.toml ... --offline`.

Write `review/CONFIRM.md`:
- blockers, if any;
- minors, each with exact fixes;
- a verdict.

Commit only that file.

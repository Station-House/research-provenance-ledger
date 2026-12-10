# Confirmation: the sequencer after fix round 1

Your review is `review/REVIEW.md`. The builder's fix report is `review/FIX-REPORT.md`, which maps each finding to its commit and tests. The branch is updated, with new commits after `bad1183`; the vendored dependencies are refreshed.

One answer the orchestrator gave in the fix round: the wire format is renamed to `rpl-entry-receipt/v1`.

Confirm that each finding (B1, M1–M3, m1–m8) is resolved correctly. Look closely at B1:
- Is the R2 conditional put (`etagDoesNotMatch: "*"`) the right primitive in `worker` 0.8.5, and does it map to R2's create-only semantics?
- Is `check_existing` complete?
- Can any interleaving of callback retries and evictions still publish two different signed batches for one range?

Also check:
- the M2 signature cache: is it ever possible to reuse a signature over different text?
- the M3 lookup and its tests.

Look for regressions the fixes introduced. Run the tests offline with `cargo --config review/vendor-config.toml ... --offline`.

Write `review/CONFIRM.md`:
- blockers, if any;
- minors, each with exact fixes;
- a verdict.

Commit only that file.

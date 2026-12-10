# Confirmation: `rpl-tlog` 0.4.0 after fix round 1

This clone now sits on the current `rust/tlog-api-v0.4` (`68db2c9`), with your review files on top. Your review is `review/REVIEW.md`, made at `4bca8a3`. Since then, two things have landed:
1. **`cf96f57`, pushed just after you started:** the builder dropped the default-off `tsa` feature. `rpl-tsa` is a plain dependency again, and the `rpl-log-worker` README gained a line about the Worker's transitive dependencies (`rsa`, `p384`, `x509-cert`, `der`). Review this difference too. `4bca8a3` may not be in this clone's history, because the branch was rewritten; compare `Cargo.toml`, `crates/rpl-tlog/Cargo.toml` and `src/lib.rs` against what you saw.
2. **The fix round**, `cf96f57..68db2c9`. `review/FIX-REPORT.md` maps each finding to its commit.

The vendored dependencies are current.

Confirm that M1, M2 and m1–m6 are resolved correctly, with no regressions. In particular:
- `receipt_status_with_leaf`'s new `Included` branch can't be fooled: the leaf proof is verified against `cp` at `receipt.leaf_index`, and the length cap applies;
- `?Sized` doesn't weaken the sealing.

Run the tests offline with `cargo --config review/vendor-config.toml ... --offline`.

Write `review/CONFIRM.md`:
- blockers, if any;
- minors, each with exact fixes;
- a verdict.

Commit only that file.

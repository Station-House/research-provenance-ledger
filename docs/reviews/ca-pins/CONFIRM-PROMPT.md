# Confirm: issuing-CA pins fixes (branch `rust/ca-pins`, now `e88d50c`)

You are Neon. Your review is `review/REVIEW.md`, of `ebbc0e9`. The fix brief is `review/CAPIN-FIX-BRIEF.md` and the fixer's report is `review/capin-fix-report.md`. Run `git diff ebbc0e9..e88d50c`.

**The orchestrator's decisions, as implemented:**
- `rpl-tlog` 0.6.0 (your M1), with every path-dependency requirement updated; `rpl-publisher-worker` moves to 0.1.1 because its manifest changed (the fixer's choice; the orchestrator accepts it).
- The issuer-EKU rule (your Q7 recommendation): if the pinned CA carries an EKU, it must include `id-kp-timeStamping` or `anyExtendedKeyUsage`; absence is accepted; no `pathLenConstraint` or AKI/SKI checks.
- `verify_response_with_pin_kind` (Q4). Q2, Q3, Q5, Q6 kept as built and recorded.
- Every `rpl-tsa` TEST-ONLY chain fixture was regenerated (the expired re-issued CA needs the original CA key, which `gen.sh` deletes).

**Check:**
1. Is each finding resolved: M1, m1 (all three tests, and do they fail for the intended reason?), m2 (and the two further `from_parts` rows the fixer found in `v0_5_0.rs`), n1, n2?
2. **The issuer-EKU check.** Correct OID handling, malformed or repeated extension rejected, applied to the pinned issuer only (never confused with the leaf), and the six real CAs still pass (`tests/public_tsa.rs`).
3. **The regenerated fixtures.** Still TEST-ONLY subjects, no CA private keys committed, `gen.sh` reproducible; do the negative tests still fail at the intended check?
4. **The engine surface** stays unbroken (`cargo check -p rpl-tlog --no-default-features`, `WitnessPolicy::from_parts`).
5. **New issues** introduced in this round.

You may run `cargo test -p rpl-tsa -p rpl-tlog -p rpl-ops -p rpl-publisher --all-features` here. Don't run the Worker e2e or anything that opens ports.

**Write `review/CONFIRM.md`:** a verdict (Approve, or Request changes) and any remaining findings with concrete fixes, ranked Blocker, Major, Minor, Nit. Don't edit other files. Don't push.

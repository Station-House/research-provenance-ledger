# Confirmation: `rpl-publisher` after the fix round, plus the seal-floor nudge

Your review is in `review/REVIEW.md` (M1–M6, m1–m4, nits, and your recommendation on item 4), on `5397914`. The fix round is `5397914..6be0f65`, now checked out: three commits. Read `git diff 5397914 6be0f65`. In those commits:
- **`rpl-tlog` 0.4.2:** the nudge constants, the `seal/nudge` path and the `rpl-seal-floor` header name.
- **`rpl-log-worker` 0.3.0:**
  - `rpl-seal-floor` on a floor 409;
  - `POST /seal/nudge` (`SEAL_TOKEN`, under `SealGate`, refused when `size > floor`, appends `rpl-seal-nudge/v1\n<floor>\n`);
  - `/add-entry` also refuses `rpl-seal-nudge/`;
  - a TEST-ONLY hook that simulates a lost seal, gated at runtime by a `test_only_hooks` config flag **and** a genesis that pins only `test-only-tsa-*` authorities.
- **`rpl-publisher`:**
  - an `fs4` lock;
  - head repair;
  - `check-mirror` exit codes;
  - the fixes for m1–m4 and the nits;
  - same-run floor recovery, with at most one nudge per run.

**Confirm, finding by finding.** Then attack the new code:
1. **The nudge.** Is it really impossible for it to cause `DuplicateSize`, `NonIncreasing` or any other alarm, including in the stale-R2 race? Can it be abused to spam a live log? Is its auth equal to `/seal`'s? Is the recovery bounded, with no loops and no unbounded token fetching?
2. **The TEST-ONLY hook.** It is compiled into every worker build and kept inert by two runtime gates. Is that acceptable for a public transparency log's production binary? Or should it be compile-time only: a cargo feature enabled only for the dev or e2e build, with `worker-build` given that feature in the dev environment? Assess the risk if both gates were somehow satisfied in production (the effect is a lost seal, which the nudge recovers from). Give a firm recommendation.
3. **Locking and the head repair.** Can `head_repair` ever write a head that `largest()` doesn't justify? Is the lock held across the re-read?
4. **Did any fix weaken a check?**

Write `review/CONFIRM.md` with:
- a verdict: Confirm, or Request changes;
- per-finding status;
- new findings, each with file:line and a fix.

Don't edit other files. Don't push.

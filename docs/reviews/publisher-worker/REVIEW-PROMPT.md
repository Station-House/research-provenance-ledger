# Review: the seal publisher as a Cloudflare Cron Worker, with a GitHub mirror (branch `rust/publisher-worker`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD`. It adds the new crate `crates/rpl-publisher-worker` 0.1.0, an e2e, and two steps in the existing CI job.

The brief is `review/CRON-BRIEF.md` and the builder's report is `review/cron-report.md`. Read:
- SPEC.md §7.1 (the publisher), §7.3 (mirrors, including the GitHub mirror's limits and branch protection), §21, and Appendix A;
- `crates/rpl-publisher/src/{mirror,seal,scan_state,io}.rs`.

Note: main has since moved. PR #22 (multi-key failover, `rpl-log-worker` 0.4.0) rewrote `scripts/e2e.sh`, and the fix round will merge it.

**Check:**
1. **The `Mirror` contract** (`mirror.rs` module docs) for `GitHubMirror`:
   - Is the publish atomic, one commit that adds the entry and updates the head copy?
   - Is the compare-and-swap real, with the ref updated with `force: false` onto a commit whose parent is the commit read, and `check_update` run against the head at exactly that commit?
   - Are `SizeTaken` and `ForeignHeadCopy` refused?
   - Does it never delete anything?
   - Does it handle `repair_head` and `published_head`?
   - Can a race, a GitHub eventual-consistency read, or a 409/422 response ever produce a wrong head or an overwritten entry?
2. **The trusted-commit shortcut** (report open question 3, and `src/github.rs`). The R2 state holds the last commit the Worker made or listed. When the tip equals it, only the head copy and its entry are read. Is that sound? What can an attacker with R2 write access alone do, or with GitHub write access alone? Is the head rule ("head = the largest entry") really preserved?
3. **Scaling** (open questions 1 and 2). The orchestrator plans these changes for the fix round. Comment on them, find their flaws, or propose better ones:
   - **(i) A rolling audit instead of the daily full rescan.** A separate "audit" scan state starts at genesis and advances by a bounded number of entries per trigger. When it reaches the main state's head, it compares the counted seals, floor and policy digest, latches on any mismatch, and restarts. Per-run cost stays bounded, and the audit never trusts the saved state.
   - **(ii) No full listing of the GitHub tree inside the Worker.** When the tip isn't the saved commit, the Worker proves that the saved commit is an ancestor of the tip, using `GET /compare/{saved}...{tip}` or a walk of the commit parents. It checks that each new commit only adds `checkpoints/<size>` entries and updates `checkpoint`, and nothing else. A non-ancestor, or any other change, means a safety latch. The full `history()` audit then moves off the Worker, to `rpl-publisher check-mirror` over a local `git clone` of the mirror using `DirMirror`, which has no API limits.
   - **(iii) Bootstrap.** With an empty mirror and no saved commit, the first publish creates the trusted commit. With a non-empty mirror and no saved commit, the Worker fails closed and tells the operator to run a bootstrap command.

   Do (i)–(iii) keep the per-run cost bounded? Do they preserve every safety property?
4. **The safety latch and alerting.** Does every Safety-class error latch? Can a transient error latch by mistake? Can the latch be bypassed? Is the operator procedure clear?
5. **Secrets.**
   - Can the GitHub token or `SEAL_TOKEN` leak into logs, errors or panics?
   - Does the token go only to the configured API base?
   - Is the configured API base restricted in production builds, for example only `https://api.github.com`?
6. **The Workers runtime.** Look for panics, unbounded memory, missing timeouts, scheduled-handler error handling, `getrandom` wasm configuration, and `wrangler.jsonc` (dev only, cron `*/10 * * * *`, no production secrets).
7. **CI.** Two steps were added to the existing job: the publisher's wasm32 clippy and its `worker-build`. Are they needed? The CTO wants CI kept conservative.
8. **Tests.** Is the fake GitHub's compare-and-swap faithful? Does the e2e prove a seal, a resume, the latch, and that the latch blocks later runs? Are any negative tests missing?

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor, nit, each with file:line and a concrete fix.

Don't edit other files. Don't push.

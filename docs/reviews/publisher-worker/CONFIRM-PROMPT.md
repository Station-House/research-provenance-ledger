# Confirm: publisher Worker fixes (branch `rust/publisher-worker`, now `800f550`)

You are Neon. Your review is `review/REVIEW.md`, of `c6538f7`. The fixer's report is `review/cron-fix-report.md`. Run `git diff c6538f7..800f550`. The range includes a merge of main (multi-key failover, `rpl-log-worker` 0.4.0); look at it only for how the conflicts were resolved.

**The orchestrator's decisions, as implemented:**
- the bounded first-parent history walk with a per-commit allowlist (your §3(ii)), with `verify_tip` latching before the seal run;
- bootstrap through `rpl-publisher bootstrap-worker-state` on a local clone;
- a rolling audit with its own `audit-scan-state`, replacing the daily rescan;
- an unreadable `scan-state` is now transient, through an additive core change in `rpl-publisher` 0.2.1;
- an HMAC-SHA256 under the `STATE_HMAC_KEY` secret on every trusted R2 object, where a bad tag latches;
- the publisher's `worker-build` CI step removed.

**Check:**
1. Is each finding resolved: B1, B2, M1–M4, m1–m5 and the nits? Is each §3 safeguard implemented as you specified? Check in particular:
   - `MAX_CATCHUP_COMMITS`;
   - merge commits, a missing ancestor, and pagination or truncation all latch;
   - the `max_size` tracking and the byte-identical head check at the tip, with both as regular files;
   - the audit's pinned target, its consistency proof to `main.head`, and `counted_at` compared below the target;
   - a latch on any alarm or fork during an audit step;
   - bootstrap emptiness decided from the root tree only, and bootstrap writing both `mirror-tip` and `scan-state`.
2. **The fixer's open question 2.** The allowlist accepts any `added` `checkpoints/<size>`. A GitHub-only writer could add a junk entry *below* the current max size, and only `check-mirror` would catch it. The orchestrator proposes, for a follow-up fix in this PR:
   - each added entry's size must be strictly greater than the running `max_size`;
   - each added entry's content must open under the genesis policy as a checkpoint of exactly that size (one blob read per walked foreign commit).

   Is that right and sufficient? Should anything else be checked during the walk?
3. **HMAC soundness.** Check:
   - domain separation per object kind;
   - constant-time comparison;
   - tags verified before any use;
   - a bad tag latches and never discards;
   - the key never logged;
   - `bootstrap-worker-state` producing tags with the same key: how does the operator supply it safely?
4. **New issues** introduced in the rework: races, unbounded loops, a latch that can be bypassed, or a transient error that latches.
5. **The audit bounds** (64 seal records and 128 fetches per step, a 168-hour stale-audit alert). Are they reasonable? Should the alert scale with log size?
6. **Tests and the e2e.** Do they prove the new properties?

**Write `review/CONFIRM.md`:**
- a verdict: Approve, or Request changes;
- any remaining findings, with concrete fixes.

Don't edit other files. Don't push.

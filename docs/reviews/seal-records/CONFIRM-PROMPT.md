# Confirmation: seal records after the fix round

Your review is in `review/REVIEW.md` (B1, M1, m1–m5, n1–n2, on `1e9e9e9`). The fix round is three commits, `1e9e9e9..73addf9` (now checked out). Read `git diff 1e9e9e9 73addf9`. The fixer's notes are summarised below; verify them against the code rather than trusting them.

- **B1.** `observe` requires contiguous indexes from 0. It authenticates every entry against `M` before looking at the prefix. Leaf 0 must be the genesis (`SealError::GenesisMismatch`), and `scan_tiles` checks that too. There are regressions for a skipped 0, a gap, a substituted entry, an index past `M`, and a wrong genesis.
- **M1.** After the floor is written, the append runs as a task detached from the HTTP request and holds a `pooled` latch. The latch is released only when Azul's append future resolves. The orchestrator checked Azul at rev `21edb38`: `AddLeafResult::resolve` returns only when the entry's watch sender fires (sequenced) or is dropped (the entry was taken from the pool and its round failed, or the DO's pool state was dropped), or immediately on RateLimited or Cached, where the entry never entered the pool. A unit test drops a request mid-append, gets 409, runs the round, and then gets 200.
- **m3.** `VerifiedSealRecord` loses `attestations()` and `times_by_authority()` and gains `authorities()`, which returns names only.
- **The rest.** m1, m2, the m4 tests, m5, n1 and n2, plus a `time.rs` doc noting that O23 is now proved in Lean (on main; the branch will merge main before the PR).

Confirm, finding by finding, whether each is resolved. Then look adversarially at the new code:
- Can the detached task leak or deadlock the gate? Consider an error inside the task, a DO eviction, and the `waitUntil` or `spawn_local` semantics in a Durable Object.
- Can any path still yield `SealAttestedCheckpoint` without a contiguous, authenticated scan?
- Did any fix weaken a check?

Write `review/CONFIRM.md` with:
- a verdict: Confirm, or Request changes;
- per-finding status;
- new findings, ranked, each with file:line and a fix.

Don't edit other files. Don't push.

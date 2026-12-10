# Confirm: scan-state fixes (branch `rust/scan-state`, now `c1fae1d`)

You are Neon. Your review is `review/REVIEW.md`, of `9b3fae5`. Since then:
- `3e9dd42` merges main, which brings PR #20's tile-auth fix: `TileSet::prove_consistency`, `PublishError::TileRead` and the `tile_error` helper;
- `c1fae1d` fixes your findings and implements decision (a).

Run `git diff 9b3fae5..c1fae1d`. Look at `3e9dd42` only for how the conflicts were resolved.

**What's new beyond your findings:**
- new `rpl-tlog` methods `scan_tiles_to` and `state_at`, for the scan to `H` from `S`'s tiles;
- an additive `WitnessPolicy::policy_digest()`, which the state carries and `resume` checks;
- a saved state above the mirror head is discarded, followed by a full scan;
- `seal_once` without a store now splits its scan of `S` at `H`.

**Check:**
1. Is each finding resolved (M1, m1–m4, n1–n4), and is decision (a) implemented as you advised? In particular, confirm that nothing is saved for a checkpoint the mirror doesn't hold, or after an error or alarm.
2. **Soundness of the new methods:**
   - Is `state_at(H)` taken from a scan of `S`'s tiles exactly what a full scan to `H` would produce? Mind records between `H` and `S`, and roots at sizes ≤ `H`.
   - Does `policy_digest` cover every verdict-relevant parameter?
   - Is the discard of a state above `H` sound, as opposed to treating it as a safety stop? (A full scan is as strict.)
3. **The PR #20 merge.** Does every tile read on the new paths go through `tile_error`? Does a tampered tile always give `TileRead`, never `ScanStateFork` or an alarm?
4. **API.** `TileSet`, `ClientState`, `TileError` and the `rpl_sig` re-export are unchanged, and `WitnessPolicy` changes only by the added method.
5. **Tests.** Are the new tests meaningful? Is anything missing?

**Write `review/CONFIRM.md`:**
- a verdict: Approve, or Request changes;
- any remaining findings, with concrete fixes.

Don't edit other files. Don't push.

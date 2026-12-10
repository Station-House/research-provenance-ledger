# Review: SPEC v0.3.5 (branch `spec/v0.3.5`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release that records what building seal records taught us (D59, Appendix H), plus O23's Lean proof.

**Context:**
- **The code it describes.** Branch `origin/rust/seal-records` (PR #15; you reviewed and confirmed it: `git show origin/rust/seal-records:docs/reviews/seal-records/CONFIRM.md`). The normative format is in `git show origin/rust/seal-records:crates/rpl-tlog/src/seal.rs` (module docs). The worker is in `crates/rpl-log-worker/src/seal.rs` and `frontend.rs` on that branch.
- **O23's proof.** It is on main: `lean/ProvenanceLedger/Time.lean`.
- **Attribution.** D59 is *the orchestrator's reading*, which the CTO hasn't confirmed yet. Check that the spec never attributes it to the CTO.

**Check:**
1. **Code fidelity.** Does every new sentence match what the code enforces? Cover:
   - the `/add-entry` prefix refusal;
   - the seal floor and the pool latch;
   - the entry budget numbers;
   - the alarm list against `SealAlarm` and the non-alarm on a token shortfall;
   - strict counting (a contiguous, authenticated scan from the genesis; only counted records give times);
   - §7.3.
2. **Soundness of the framing argument.** The spec says the defects outside the signed note are evidence only because ordinary submissions can't begin with the prefix. Is that argument complete? Could anyone other than the operator get bytes with that prefix into the log? Consider the genesis and any other append path.
3. **Consistency** with the rest of SPEC.md: §6 assumptions, §7.1–§7.8, §20 (O23 row), §21 residuals (should D59 add or change any?), §22, Appendix A (`max_entry_size`), and the header and version lines.
4. **Staleness.** Is there any remaining text that the new rules contradict? For example "a later record for the same or a smaller size", "scanning valid seal records", or "to be pinned by O23".
5. **Clarity.** Is it clear and concise?

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor or nit, each with the line and **exact replacement wording**.

Don't edit other files. Don't push.

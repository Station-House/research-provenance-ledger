# Review: multi-key genesis and standby-key failover (branch `rust/multi-key`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD`. It contains `rpl-log-worker` 0.4.0, `rpl-ops` 0.1.2, and an e2e failover test.

The brief is `review/MULTIKEY-BRIEF.md` and the builder's report is `review/multikey-report.md`. Read SPEC.md §7.1 (Signatures, Key custody), §7.8 and §21 ("Hosted log key").

**Background.** The CTO's D61 pins two log keys at genesis: an active key (the Worker secret) and an offline standby key. A failover means putting the standby key into the secret and restarting.

Azul's `tlog_checkpoint::open_checkpoint` requires a valid signature from *every* verifier in its list. So the builder hands Azul a list holding only the genesis key that signed the stored copies (`GenesisCheckpointKeys`), and adds stricter checks of its own.

**Check:**
1. **Fail-closed soundness.** Can a checkpoint signed by a key outside the genesis ever open? Check that every genesis-key signature line on the stored notes is verified. Can an attacker who can write to R2 but doesn't hold a genesis key cause an open, a rollback, or a split between the Durable Object copy and the R2 copy? Look at the two-signature-line case, unknown key IDs, key-ID collisions between genesis keys, and lines from a non-genesis key with the same name. Confirm the Azul claims against the source at rev `21edb38` (in the cargo git checkouts).
2. **Completeness.** Do the receipts (kind 2), seal records (kind 3), `/seal`'s `trusted_head`, the nudge, the batcher and the frontend all work across a failover? Is anything still checked only against the active key?
3. **Open question 1.** A crash in the first round after a failover leaves the two stored copies signed by different keys, and the sequencer refuses to load. The orchestrator's current lean is to accept this as a stated residual with an operator runbook. Assess the options:
   - (a) a residual plus a runbook;
   - (b) a narrow automatic repair;
   - (c) an upstream Azul change to open with "any one" key.

   Is there a simpler safe design the builder missed? For example, could load open each copy with its own key's list? If the runbook is the answer, what exactly should the operator do, safely?
4. **Open questions 2–3.** The Cleaner's extra R2 read against the subrequest budget, and code-1-only signing against genesis keys with codes 2–3. Should `rpl-ops genesis` refuse a log key the worker can't load, rather than warn?
5. **Tests.** Does the e2e failover really prove continuity: old-era receipts and checkpoints still verify, the scan counts both eras' seals, and the mirror extends? Are any negative tests missing?
6. **API.** `rpl-tlog` and `rpl-sig` must be unchanged.

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor, nit, each with file:line and a concrete fix.

Don't edit other files. Don't push.

# Review: persisted seal-scanner state (branch `rust/scan-state`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD`. It adds:
- `rpl-tlog` 0.5.0: `SealScanState`, plus `SealScanner::state`, `resume`, `scan_tiles_from` and `reverify_counted`. `seal_for` and `first_seal_including` now return a `Result`.
- `rpl-tsa` 0.1.1: a `VERSION` constant.
- `rpl-publisher` 0.2.0: `ScanStateStore`, `seal_once_with_state`, `FileScanState`, and the CLI's `--state`.
- an e2e.

The goal: the publisher runs every 10 minutes in a Cloudflare Cron Worker and must not rescan the whole log each run. The brief is `review/BRIEF.md` and the builder's report is `review/BUILDER-REPORT.md`. Read SPEC.md §7.2 (D57, D59, the seal scan) and §7.1 (the publisher).

**The core requirement:** a scan resumed from saved state is **exactly as strict as a full scan from leaf 0**. Every verdict on a new entry must be identical: counted, ignored with its reason, and each alarm with all its fields.

**Decisions the orchestrator already made** (the fix round will implement them, so comment on them but don't report them as findings):
- **(a) The publisher saves state only for checkpoints the mirror holds.** A run resumes to the mirror's verified head, saves there, and then continues to `S`/`M` in memory. After it mirrors `M`, it saves at `M`. The reason: the state must never run ahead of the mirror, so a stale cached `GET /checkpoint` below the saved head is already a rollback under the existing rule, not a new false safety stop.
- **(b) No MAC on the state.** It is trusted like the configuration, and `check-mirror` is the full-scan audit. The Worker PR will add a periodic forced full rescan.
- **(c) The verifier-version binding stays** (the report's open question 3).
- **(d)** Report §7 Q5: `seal_once` without a store now resumes the scan of `M` from the in-memory scan of `S`. Check that this is equivalent.

**Check:**
1. **Equivalence and soundness.** Is the argument that `(binding, head, floor, counted_at)` determines every later verdict complete? Look for any state `judge` or `observe` reads that isn't persisted. Does `resume` authenticate everything: the binding, the consistency proof, the new head under the policy, and the verifier version? Can `scan_tiles_from` skip, reorder or misread an entry? Is the root used for a seal record at the right size?
2. **Encoding.** Is it canonical, and is the parser strict? Check: round-trip identity, every internal-consistency check, caps before allocation, integer overflow, base64 canonicality, and trailing bytes.
3. **Alarms.** Is exporting state refused after any alarm, on every path? Could a resumed scanner ever hide an alarm a full scan would raise?
4. **Publisher.** For each of these, check the behaviour:
   - fork or rollback against saved state stops as a safety error, never a silent full scan;
   - an undecodable or foreign state falls back to a full scan;
   - state is never saved after an alarm or an error;
   - the save is atomic;
   - `check-mirror` still does a full scan;
   - `reverify_counted` is used correctly for the latest seal's summary;
   - the skip rule still works.
5. **API.** Is `rpl-tlog` 0.5.0 justified? The consensus engine pins `TileSet`, `ClientState`, `WitnessPolicy` and the `rpl_sig` re-export, all with default features off. Confirm they're untouched.
6. **Tests.** Do the equivalence and negative tests pin the requirement? Would a subtly wrong resume pass them? Name any missing cases.
7. **Spec.** Look at the builder's report §5 (the spec sentences to revisit). Are they right, and is any missing?

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor, nit, each with file:line and a concrete fix.

Don't edit other files. Don't push.

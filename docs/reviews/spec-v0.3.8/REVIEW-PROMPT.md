# Review: SPEC v0.3.8 (branch `spec/v0.3.8`, head `d931a26`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release with no code change. It brings the spec up to what was built since v0.3.7 (Appendix K): resumable seal scans (D62), multi-key failover (D63), the seal publisher Worker (D64), the origin and key ceremony (D65), and issuing-CA pins for timestamp authorities (D66, amending D56).

The writer's brief is `review/SPEC038-BRIEF.md` and its report `review/spec038-report.md`. For D66, the builder's report is `review/capin-report.md` and your own code review of that branch is `review/CAPIN-REVIEW.md`.

**Context:**
- **The CTO's rulings** (2026-12-10), and only these: the origin `rpl.stationhouse.ai/log`; follow accepted best practice for timestamp-authority pinning; the key ceremony is done (two code-1 keys generated offline, encrypted backups, public keys handed over). Everything else (the resumable-scan design, the Worker's HMAC on R2 state, the Appendix A constants, the issuing-CA reading of "best practice", the issuer-EKU rule, the protected mirror branch) is *the orchestrator's reading* and must be marked so, awaiting the CTO's confirmation.
- **D66 is ahead of the code on purpose.** The `rust/ca-pins` branch at `ebbc0e9` is in its fix round (your review's findings, plus `rpl-tlog` 0.6.0 and the issuer-EKU rule: if the pinned CA carries an EKU, it must include `id-kp-timeStamping` or `anyExtendedKeyUsage`). The spec PR merges only after that branch. Review D66 against the design as decided, not against `ebbc0e9`'s version numbers.
- **Already decided by the orchestrator for the fix round** (don't re-raise; comment only if you disagree):
  - The Worker's trigger interval stays a stated deployment rule (the cron equals `P_seal`; changing `P_seal` needs a redeploy).
  - The unauthenticated latch and failure counter in R2 are accepted as a §21 residual (deleting the latch can't get past a real safety condition, which is detected again on the next run; resetting the counter delays an alert).
  - Appendix A gains the four of our own limits the writer left out (`MAX_STATE_FILE_LEN`, the 4096-byte key-file cap, `MAX_VERIFIER_LEN`, `MAX_BINDING_FIELD_LEN`); GitHub's own API limits stay out.
  - The CA-lifetime "roughly 6–15 years" is replaced by the six CAs' actual expiry dates (2032-06 to 2041-07).
  - The tile-auth fix (`rpl-tlog` 0.4.3) needs no D-row.

**Check:**
1. **Attribution.** Is every statement attributed correctly: the CTO's rulings versus *the orchestrator's reading*? Is anything the orchestrator chose worded as the CTO's? Does the confirmation list in the header and Appendix K cover every reading?
2. **Faithfulness to the code** at `origin/main` (`c416c33`) for D62–D64: `crates/rpl-tlog/src/scan_state.rs`, `crates/rpl-publisher/`, `crates/rpl-log-worker/` (README runbook, `src/signer.rs`), `crates/rpl-publisher-worker/` (`src/github.rs` and `src/run.rs` module docs, README, `config.dev.json`). Does the spec claim more than the code does anywhere (what `verify_tip` proves, what `check-mirror` reports, what the HMAC protects, what the audit catches, what failover covers)?
3. **D66 soundness and completeness** against `review/capin-report.md` and your `CAPIN-REVIEW.md`: the token rule, one level, the CVE-2026-39984 constraint, fail-closed counting, format 2 still decoded, `policy_digest` binding the pin kind, the record budget numbers.
4. **Residuals (§21).** Are the new residuals stated honestly and completely: the failover stall, the saved-state and latch residuals, a genuine log-signed but unsealed checkpoint in the mirror, a compromised issuing CA's larger blast radius?
5. **Consistency.** Appendix A values against every bound and relation in the spec; D-rows against the sections they cite; the header line; no stale statement (for example the sequencer's old one-key limit stated as present fact, or "format 2" where format 3 is now meant).
6. **Public-repo hygiene.** No local paths, private names or emails.

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked Blocker, Major, Minor, Nit, each with the SPEC.md line and a concrete replacement text.

Don't edit other files. Don't push.

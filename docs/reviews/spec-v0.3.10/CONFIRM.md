# Cross-model confirmation: SPEC v0.3.10 fixes (`spec/v0.3.10`, `73afcd7`)

**Reviewer:** Neon
**Scope:** `git diff 3044b8c..73afcd7 -- SPEC.md` against `review/REVIEW.md` and the checked-in sources.

## Verdict

**Approve.**

All ten findings from `review/REVIEW.md` (`M1`–`M4`, `m1`–`m2`, `n1`–`n4`) are resolved, every departure from the suggested replacement text is accurate against the sources, attribution is preserved, and no new issues or public-repository hygiene problems were introduced.

---

## Verification of findings and departures

| Finding | Status | Notes |
|---|---|---|
| **M1** (§7.1 line 189) | Resolved | `rpl-publisher-worker` initial production deployment corrected from `v0.1.1` to `v0.1.2` (matching `deploy-production-v1` / `a655c4d`). |
| **M2** (§7.9.1 line 303) | Resolved | Departure accepted: stating the initial deployment (`rpl-publisher-worker` 0.1.2 from `a655c4d`, tag `deploy-production-v1`) and then the 2026-12-14 upgrade to `0.2.0` from `878cca8` (tag `publisher-worker-v0.2.0`) in its own sentence is clearer than the suggested phrasing and matches `docs/DEPLOYMENTS.md` verbatim. |
| **M3** (§7.9.1 line 303, §22 D71 line 771, Appendix A line 802) | Resolved | `5 s` (alert Worker) added to D71 and Appendix A, inline `*the orchestrator's reading*` added in §7.9.1, the 10× headroom statement scoped to the sequencer and publisher, and sequencer initialization (`1.4 to 1.8 s`) added to Appendix A. Departure accepted: noting that `rpl-alert` "wasn't measured, and its work per invocation is small" avoids elevating its README's rough ~1 ms estimate into a spec number. |
| **M4** (§21 line 687) | Resolved | Departures accepted: shorter sentences improve readability; stating that a Slack outage or revoked webhook leaves "the outside heartbeat's own integrations" is more accurate than "only email" (Healthchecks.io's Slack integration is separate from the shared incoming webhook, while its email integration also survives a Slack outage); both blind spots (unverified signatures/counted seals in `rpl-freshness`, and what a forged heartbeat ping hides on an idle log or under a Cloudflare compromise holding `GITHUB_TOKEN`) are stated honestly. |
| **m1** (§7.9.1 line 306) | Resolved | Departure accepted: "a verifier, the freshness check or another outside client" plus the parenthetical noting that the publisher Worker's same-zone subrequests skip the zone's WAF rules anyway accurately reflects `docs/DEPLOY.md` (step 0.7 and "What is public"). |
| **m2** (Appendix M lines 1034, 1039–1043, 1046–1047) | Resolved | Intro wording updated to cover deployment facts, row 2 marked `D71 (deployment facts)`, missing `Header` and `§22 (D73)` entries added, and the new review-fix row accurately lists every modified section (`§7.1, §7.5, §7.9, §7.9.1, §7.9.2, §21, §22 (D71), Appendix A, Appendix M`). |
| **n1** (§7.9.2 line 315) | Resolved | Departure accepted: "a trigger that finds the latch set, can't read its state or fails sends nothing" maps directly to `Verdict::Stopped`, `Verdict::NoState`, and `Verdict::Failed` in `crates/rpl-publisher-worker/src/heartbeat.rs`. |
| **n2** (§7.9.2 line 317) | Resolved | Updated to "in about 25 hours of the first deployment", matching `docs/DEPLOY.md`. |
| **n3** (§7.9 line 292) | Resolved | `/init` added alongside `/seal` and `/seal/nudge` under `SEAL_TOKEN`. |
| **n4** (§7.5 line 225) | Resolved | Updated to "operational configuration" covering `max_entry_size`, the Workers' limits, and the paging thresholds (`D64, D71, D73`). |

---

## Remaining findings

None.

---

## Checks verified clean

- **Attribution:** Unchanged except for the inline `*the orchestrator's reading*` mark on CPU limits in §7.9.1 and the Appendix M deployment-facts / review-fix updates. Earlier readings (D62–D64) remain untouched.
- **No regressions / public-repository hygiene:** Only public git metadata (`878cca8`, `publisher-worker-v0.2.0`) and generic architectural terms were added; no private names, paths, account identifiers, or secrets appear.

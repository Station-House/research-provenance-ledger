# Confirmation: SPEC v0.3.7 (`bfc7ba8`)

**Verdict: Approve (ready to tag `spec-v0.3.7`).**

Reviewed `git diff d753fe3..bfc7ba8 -- SPEC.md` and the full resulting `git diff origin/main...bfc7ba8 -- SPEC.md` against `review/REVIEW.md` and the codebase (`crates/rpl-tlog`, `crates/rpl-log-worker`, `crates/rpl-publisher`).

---

## Per-Finding Status

| ID | Summary | Status | Verification |
|---|---|---|---|
| **M1** | §7.3 and §21 mirror-independence honesty (fast-forward `HEAD` rewrites, Git-commit-history auditing, non-bypassing token identity, GitHub admin compromise) | **Fixed** | §7.3 (line 193) and §21 (line 574) now state that a `contents`-write token on a protected branch can still push a fast-forward commit overwriting or deleting `checkpoint` and `checkpoints/*` at the branch tip with a forged fork; that earlier checkpoints survive a Cloudflare-only compromise only in earlier Git commits (requiring a non-bypassing token identity with no admin bypass); that detection requires a pinned head or explicit commit-history auditing (which no verifier or publisher code implements yet), not branch-tip reads (`raw` URLs, shallow clones, or `rpl-publisher check-mirror`); and that a compromised GitHub repo/org admin or adversarial operator can remove protection, force-push, roll back, withhold newer seals, or delete the repository and its history. Appendix J (line 833) matches. |
| **M2** | Attribution of the protected mirror branch in §21 and Appendix J | **Fixed** | §21 (line 574) marks the protected branch and non-bypassing contents-only token explicitly as `(*the orchestrator's reading*, §7.3)`; §7.3 (line 193) keeps `(*the orchestrator's reading*)`; Appendix J (line 833) `Decision` column now reads `*the orchestrator's reading*, extending D61`; §22 D61 (line 645) and Header (line 5) attribute only the CTO's 2026-12-10 decisions. |
| **M3** | Key-custody honesty (Cloudflare-account-takeover example; `crates/rpl-log-worker` v0.3.0 one-key limit and publisher adapter status) | **Fixed** | §7.1 (line 174) clarifies that the standby key covers loss without exposure (both the Worker secret and encrypted offline backup lost or unrecoverable), explicitly states `(A Cloudflare account takeover is a compromise of the active key, not a loss.)`, and notes with §21 (line 574) that every genesis key, active or standby, keeps verifying so compromising either requires a new log and genesis. §7.1 (line 178) states that `crates/rpl-log-worker` v0.3.0 accepts a genesis with one log key and verifies only the active key's checkpoints (multi-key support follows before D61's two-key genesis is deployed), and that the Cloudflare Cron Trigger Worker and GitHub mirror adapter for `crates/rpl-publisher` v0.1.0 follow. Appendix J (line 830) notes the sequencer's current one-key limit. |
| **m1** | Appendix A bounds for `P_seal_min` (`≤ P_seal`) and `P_release_sla` (D61-implied bounds) | **Fixed** | Appendix A line 657 sets `P_seal_min` to `TBD, within [P_batch, P_seal] (5 s to 10 min with D61's values)`. Line 685 updates `P_release_sla` to `TBD (with D61's values, > 60 min 5 s, conservatively > 75 min, plus custodian processing time)`. |
| **m2** | Clarity and consistency edits (Header, §7.2, Appendix A `P_k_tsa`, Appendix J) | **Fixed** | Header (line 5) uses `encrypted offline backup` and `The sequencer batches every 5 s and the publisher seals every 10 minutes`; §7.2 (line 182) cites `D57, D59 and D60, all confirmed by the CTO, 2026-12-10`; Appendix A (line 662) separates D61's 3-of-6 tolerance from the `≥ 3` hard bound; Appendix J (line 830) uses `encrypted offline backup`. |

---

## Mechanical & Adversarial Checks

- **Mechanical edits:** Clean. Only `SPEC.md` changed (`+33 / -19` across `origin/main...bfc7ba8`), all table pipes and markdown formatting are intact, and no edits introduced doubled, truncated, or garbled text.
- **Attribution:** Clean. No stale `"to be confirmed"` marks remain anywhere in `SPEC.md`; D59, D60, and D61 are attributed to the CTO (2026-12-10), and the protected mirror branch / contents-only token remains marked `*the orchestrator's reading*` in every location (§7.3, §21, Appendix J).
- **Consistency & code fidelity:** All Appendix A values and bounds (`P_batch`, `P_seal_min`, `P_seal`, `P_seal_max`, `P_mmd`, `P_clock_skew`, `P_tsa_list`, `P_k_tsa`, `P_beacon_lag`, `P_release_sla`), key-custody claims, and mirror-independence statements are internally consistent and honest against `crates/rpl-tlog`, `crates/rpl-log-worker`, and `crates/rpl-publisher`.

---

## Remaining Findings

None.

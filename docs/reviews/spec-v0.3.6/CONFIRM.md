# Confirmation: SPEC v0.3.6 (`5535d95`)

**Verdict: Confirm (ready to tag `spec-v0.3.6`).**

Reviewed `git diff f812625 5535d95 -- SPEC.md` and the full resulting `git diff origin/main...5535d95 -- SPEC.md` against `review/REVIEW.md` and `origin/main` (PR #17).

---

## Per-Finding Status

| ID | Summary | Status | Verification |
|---|---|---|---|
| **M1** | `Sealer::nudge` preconditions (`floor ≥ 1`, `0 < size ≤ floor`), `SealGate` non-queuing/pool latch, `409` decimal `rpl-seal-floor`, and prefix-refusal scope | **Fixed** | §7.2 (line 180) updates the gate sentence to `"one seal or nudge request at a time"` (refused, not queued, while either is in flight or waiting unsequenced), marks `(D60, *the orchestrator's reading*)`, specifies `409` with decimal `rpl-seal-floor: <floor>`, specifies `rpl-seal-nudge/v1\n<floor>\n` (`floor ≥ 1`, non-empty checkpoint with `0 < size ≤ floor`, refusing unset floor / empty or uncheckpointed log / `size > floor` with `409`, timestamp-authority phase only, `≤ max_entry_size`), and scopes the `rpl-seal-nudge/` refusal to every non-nudge append path. §22 D60 (line 641) and Appendix I (line 817) match. |
| **M2** | Publisher extend-before-nudge safety check (`N4`), already-grown same-run recovery path, and no-alarms gate before mirroring | **Fixed** | §7.1 (line 171) requires a contiguous scan from genesis with no alarm counting the seal record (and extending `S` + matching `S` and sent tokens for a new seal), proves the re-read checkpoint extends `S` before nudging, covers both the already-grown and nudge recovery paths in the same run (at most once per run, stopping on a second floor refusal). Appendix I (line 818) matches. |
| **m1** | Mirror head-copy byte-identity, idle-run repair (`M2`), and empty-mirror foreign-copy alarm (`N3`) | **Fixed** | §7.3 (line 189) states the largest immutable checkpoint is authoritative, defines stale copies strictly as byte-identical to an earlier mirrored checkpoint (repaired on the next run, even when idle), and classifies any copy byte-identical to no mirrored checkpoint (including any copy on an empty mirror) as a safety alarm that is never overwritten. §22 D60 (line 641) and Appendix I (line 819) match. |
| **m2** | Stale `crates/rpl-tlog` 0.4.2 version and `v0.3.5` review directory | **Fixed** | Header (line 5) lists `crates/rpl-tlog` 0.4.2, Header (line 15) updates to `v0.3.2–v0.3.5` (`docs/reviews/spec-v0.3.2/` through `docs/reviews/spec-v0.3.5/`), §7.1 (line 176) adds `v0.4.2`, and §7.2 (line 180) points to `crates/rpl-tlog` `seal.rs` for both layouts. |
| **m3** | §9 `"record replayers"` terminology collision with `Replayer` actor | **Fixed** | §9 (line 283) now reads `"record readers skip them"` and cites `D57, D59` on seal records. |
| **n1** | Header summary and Appendix I `Where` cross-references | **Fixed** | Header (line 5) includes the mirror head-copy rule, and Appendix I (lines 817–819) `Where` columns match all touched sections (`Header, §7.1, §7.2, §9, §22`; `Header, §7.1, §22`; `Header, §7.3, §22`). |

---

## Mechanical & Adversarial Checks

- **Mechanical edits:** Clean. Every replacement landed at the exact intended span with no doubled, truncated, or garbled text. The nudge format `` `rpl-seal-nudge/v1\n<floor>\n` `` renders with properly escaped `\n` in both §7.2 (line 180) and §22 (line 641), consistent with `` `<origin>\n<size>\n<base64(root)>\n` `` on line 180.
- **Code fidelity:** Every statement in the full `origin/main...5535d95` diff matches `crates/rpl-tlog` 0.4.2, `crates/rpl-log-worker` 0.3.0, and `crates/rpl-publisher` 0.1.0 on `origin/main`.
- **Attribution:** Clean. D60 is marked *the orchestrator's reading* in the Header (line 5), §7.2 (line 180), and §22 (line 641, `To be confirmed by the CTO`), and is never attributed to the CTO.

---

## New Findings

None.

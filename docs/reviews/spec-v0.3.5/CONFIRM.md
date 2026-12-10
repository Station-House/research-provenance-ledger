# Confirmation: SPEC v0.3.5 (`1b0ce4e`)

**Verdict: Confirm (ready to tag `spec-v0.3.5`).**

Reviewed `git diff 7bb4fae 1b0ce4e -- SPEC.md` and checked the updated `SPEC.md` against `origin/rust/seal-records` (`crates/rpl-tlog` 0.4.1, `crates/rpl-log-worker` 0.2.0) and `lean/ProvenanceLedger/Time.lean`. Every finding from `review/REVIEW.md` (M1–M5, m1–m4, n1–n3) is cleanly resolved, all light style edits preserve exact meaning, no new inconsistencies or stale passages were found, and D59 remains strictly attributed as *the orchestrator's reading* (to be confirmed by the CTO).

---

## Per-finding status

| Finding | Status | Verification |
|---|---|---|
| **M1** (Stale v0.3.4 counting & scanning rules in §7.2, §7.3, Appendix H) | **Resolved** | §7.2 (line 178) now defines **`S` is a seal exactly when its record counts** via a contiguous, gap-free scan from index 0 (verified as the pinned genesis) with strictly increasing counted sizes; §7.3 (line 187) requires the same full contiguous scan and changes `"no new valid seal record"` to `"no new counted seal record"`; Appendix H (line 804) matches. Light style edits (`if and only if`, commas) preserve exact meaning. |
| **M2** (Incomplete seal-record validity definition in §7.2) | **Resolved** | §7.2 (line 178) now requires well-formed record and note, kind-3 verification under a log key and binding, origin match, `0 < size(S) ≤ i`, log consistency (O27), at most `\|P_tsa_list\|` tokens with pairwise distinct SHA-256 hashes each matching its signed note hash, and `≥ P_k_tsa` distinct verified authorities — matching `SealRecord::verify`, `SealScanner::judge`, and the structural-defect list. |
| **M3** (Incomplete framing-evidence argument in §7.2, §22, Appendix H) | **Resolved** | §7.2 (line 178), §22 D59 (line 636), and Appendix H (line 800) now cover **every append path other than the operator-authenticated seal request**, explicitly account for entry 0 (the pinned format-2 genesis starting with `0x02`, skipped by the scan), and state that both outside-the-note defects (framing, extra/non-canonical signature lines, carried tokens) and replay alarms (`DuplicateSize`, `NonIncreasing`) rest on that prefix refusal. |
| **M4** (Self-contradiction on compromised pin removal in §7.2) | **Resolved** | §7.2 (line 178) now reads `(a stricter verifier, or a verifier distrusting a compromised pin retroactively, §21)`, eliminating the conflict with `"removing a retired or compromised pin never invalidates past seals"` later in the same paragraph. |
| **M5** (`max_entry_size` vs §7.5 governance and §7.2 cross-reference) | **Resolved** | §7.5 (line 202) scopes custodian cosignatures to `P_*` parameters and explicitly excludes deployment settings such as `max_entry_size`; §7.2 (line 178) names `max_entry_size` and notes the sequencer refuses oversize records before signing; Appendix A (line 650) marks it outside `ParamChange` with value `≤ 65 535 (default 65 535)`. |
| **m1** (Ambiguous `48.7 KB` vs `54.4 KB` entry-budget prose) | **Resolved** | §7.2 (line 178) and Appendix H (line 802) now clearly distinguish the ~48.7 KB token+per-token-line budget at 65 535 bytes, the 37.1 KB of measured tokens, and the resulting 54.4 KB full record. |
| **m2** (Stale implementation status in §7.1) | **Resolved** | §7.1 (line 174) now lists O23 in `lean/`, seal records and scanning in `crates/rpl-tlog` v0.4.1, and `crates/rpl-log-worker` v0.2.0 with `POST /seal` and prefix refusal, leaving only reserved composite witness cosignatures and post-genesis `ParamChange` as future work. (Closing the `rpl-tlog` parenthetical before `rpl-tsa` improves readability.) |
| **m3** (`SealGate` refusal, contiguous genesis-checked scan, counted tokens) | **Resolved** | §7.2 (line 178), §22 D59 (line 636), and Appendix H (line 801) state that seal requests are refused (not queued) while one is in flight or an earlier record waits unsequenced, specify counted tokens (first valid token per authority) for `T_ckpt`/`T_late`, and make the gap-free genesis-verified scan explicit. |
| **m4** (§21 linear full-log scan cost in TSA phase) | **Resolved** | §21 (line 569) notes the linear scan-from-genesis cost for fresh relying parties until witness cutover (`a cost linear in the log's size until witness cutover`). |
| **n1** (O23 Lean proof precision & §20 formatting) | **Resolved** | §7.2 (line 180), §20 O23 (line 535), and Appendix H (line 805) accurately cite `tCkpt_eq_lowerMedian` matching `crates/rpl-tlog`'s sort-and-index computation, bold `**Proved**`, say `"counted seal record"`, and cite `lean/ProvenanceLedger/Witness/Time.lean`. |
| **n2** (§7.2 mirror-stall wording) | **Resolved** | §7.2 (line 178) now says `"new counted seal records"`, matching §7.3. |
| **n3** (Header crate path & framing summary; Appendix H `Where`) | **Resolved** | Header (line 5) uses `crates/rpl-log-worker` 0.2.0 and matches M3; Appendix H (line 803) includes `Header`. |

---

## Adversarial & genesis checks

- **Genesis format byte `0x02` (`origin/rust/seal-records:crates/rpl-tlog/src/genesis.rs`):** Confirmed. `GENESIS_FORMAT: u8 = 2` (`:95`), `encode` begins with `vec![GENESIS_FORMAT]` (`:440`), and `Genesis::from_bytes` reads `format = r.u8()?` and rejects anything `!= GENESIS_FORMAT` with `GenesisError::UnsupportedFormat` (`:551-554`). Because `0x02 != b'r'`, no valid format-2 genesis can start with `rpl-seal-record/`, and `SealScanner::observe` (`seal.rs:1439-1443`) and `scan_tiles` (`:1634-1635`) also verify leaf 0 against `policy.genesis_pin()` and never inspect leaf 0 as a seal record.
- **Attribution:** Checked every mention of D59 across `SPEC.md` (lines 5, 174, 178, 187, 535, 569, 636, 650, 800–806). D59 is explicitly marked *the orchestrator's reading* (to be confirmed by the CTO) in the header (line 5), on first inline mention in §7.2 (line 178), and in §22 (line 636), and is never attributed to the CTO.
- **Code fidelity & cross-section consistency:** Every new sentence in §7.1–§7.3, §7.5, §20, §21, §22, Appendix A, and Appendix H agrees with `crates/rpl-tlog` 0.4.1, `crates/rpl-log-worker` 0.2.0, `lean/ProvenanceLedger/Time.lean`, and the rest of `SPEC.md`. No stale v0.3.4 counting/scanning or pre-seal-record wording remains.

---

## New findings

None.

# Confirmation Review: SPEC v0.3.8 fixes (`spec/v0.3.8`, `b359fdd`)

**Verdict: Approve**

Every finding from `review/REVIEW.md` (M1, M2, m1–m5, n1–n4) is resolved, all six departures from the suggested replacement text are verified correct against the code (`origin/main` `c416c33` and `origin/rust/ca-pins` `e88d50c`), the four new Appendix A rows match the code and carry `*the orchestrator's reading*`, attribution is clean throughout, and no new issues were introduced. One pre-existing GitHub Markdown table defect at `SPEC.md:841` (requested in the prompt) is recorded below as a non-blocking Nit with exact replacement text.

*(Pre-merge reminder, already noted in the fixer's report: archive `docs/reviews/spec-v0.3.8/` before merging, since `SPEC.md:19` now cites it, and merge after `rust/ca-pins` `e88d50c` lands.)*

---

## Remaining Findings

### Blocker

None.

### Major

None.

### Minor

None.

### Nit

#### N1. Pre-existing unescaped `|` inside a table cell breaks rendering on GitHub (`SPEC.md:841`)

- **Problem:** In Appendix G, line 841 contains ``at most `|P_tsa_list|` tokens`` inside a 3-column Markdown table row. Under the GitHub Flavored Markdown (GFM) Tables specification (§4.10), table cells are split on unescaped `|` **before** inline code spans are parsed. On GitHub this row splits into 5 cells: column 1 truncates at ``at most ` ``, column 2 renders as `P_tsa_list`, column 3 renders as the remainder of the description, and the real `Where` and `Decision` columns are silently dropped. (Verified across the entire file: line 841 is the only table row in `SPEC.md` with mismatched unescaped pipe counts.)
- **Replacement for `SPEC.md:841` (GFM-escaped pipes, preserving exact notation):**
  ```markdown
  | Confirmation wording: a seal record's validity spelled out for invalid and duplicate-authority tokens (`0 < size(S) ≤ i`, at most `\|P_tsa_list\|` tokens, log-order scan, self-verifying alarm); the timestamp-authority phase's `P_mmd` margin; seal records listed under `A-sig`; §7.3's coverage of a seal | §6 (`A-sig`), §7.2, §7.3, §7.5, Appendix A | D57 (confirmation fix) |
  ```
  *(Alternatively, for parser-universal rendering outside GFM, replace ``at most `|P_tsa_list|` tokens`` with ``at most one token per authority in `P_tsa_list` `` — matching the style used in `SPEC.md:687`.)*

---

## Verification Checklist

### 1. Findings M1, M2, m1–m5, n1–n4 and the six departures

- **M1 (`SPEC.md:200`, `SPEC.md:593`):** Resolved.
  - **Departure 1 (§7.3, `bootstrap-worker-state` scope):** **Verified correct** against `crates/rpl-publisher/src/bin/rpl-publisher.rs:555-572`. `bootstrap-worker-state` writes only `mirror-tip` and `scan-state`, never `audit-scan-state`, so scoping it to sealing stalls (`it can stall sealing until the operator restores state with bootstrap-worker-state, or keep the rolling audit from completing (§21)`) is more accurate than the original review text.
- **M2 (`SPEC.md:659`, `SPEC.md:662`, `SPEC.md:699`, `SPEC.md:836`):** Resolved. All four CTO-attributed rows (D56, D59 (4), Appendix A `P_tsa_list`, Appendix G D56) now explicitly mark the v0.3.8 amendments as `*the orchestrator's reading*`.
- **m1 (`SPEC.md:247`, `SPEC.md:249`):** Resolved. The fourth bullet (`no ambiguity across authorities`) is now part of the `if and only if` list and explicitly states the pre-`genTime` fail-closed order, matching `origin/rust/ca-pins` (`e88d50c`) `crates/rpl-tsa/src/verify.rs:321,355,982-991`.
- **m2 (`SPEC.md:200`, `SPEC.md:201`):** Resolved. Unreadable `mirror-tip`/`scan-state` (stops run, counted as failure), unreadable latch (stops run and pages at once), unreadable/undecodable `audit-scan-state` (pages and skips step / restarts cycle), and target comparison below `min(target, main)` all match `crates/rpl-publisher-worker/src/run.rs` and `crates/rpl-publisher/src/audit.rs`.
  - **Departure 2 (stall-timer anchor):** **Verified correct** against `crates/rpl-publisher-worker/src/run.rs:645,662-685`. `audit_alerts` evaluates `scheduled_ms - p.last_progress_ms()` on whatever `AuditState` was last saved (including a completed earlier cycle), so `measured from the last progress saved, so it has no anchor until a step has saved some` is more accurate than the original review text.
- **m3 (`SPEC.md:199`, `SPEC.md:593`):** Resolved. Accurately states that `check-mirror` reports a mirrored checkpoint only if it covers no counted seal record at all (`crates/rpl-publisher/src/seal.rs:1022`).
- **m4 (`SPEC.md:592`):** Resolved. Accurately states `resign-checkpoint` is timestamp-authority phase only (`crates/rpl-ops/src/resign.rs:19-21`).
- **m5 (`SPEC.md:175`, `SPEC.md:176`, `SPEC.md:184`):** Resolved. Inline `*the orchestrator's reading*` marks added to D62, the tile-auth fix, Failover (D63), and D66.
- **n1 (`SPEC.md:217`, `SPEC.md:889`):** Resolved. §7.5 cites D55, D56 and D66, and Appendix K's D66 row includes `§7.5`.
- **n2 (`SPEC.md:19`):** Resolved (`v0.3.2–v0.3.8`, `docs/reviews/spec-v0.3.8/`).
- **n3 (`SPEC.md:883-886`):** Resolved.
  - **Departure 3 (`Header` on the limits row at `SPEC.md:886`):** **Verified correct.** Header line 5 explicitly lists `the new Appendix A limits` among the items awaiting confirmation.
- **n4 (`SPEC.md:180`, `SPEC.md:669`, `SPEC.md:687`):** Resolved. Verified all six crate versions against `Cargo.toml` at `e88d50c`: `rpl-tlog` 0.6.0, `rpl-tsa` 0.1.2, `rpl-ops` 0.2.0, `rpl-publisher` 0.2.2, `rpl-log-worker` 0.4.1, `rpl-publisher-worker` 0.1.1.
  - **Departure 4 (avoiding `|P_tsa_list|` inside the table cell at `SPEC.md:687`):** **Verified correct.** Prevents the same GFM table-splitting bug found at line 841.
- **Departure 5 (D66 issuer rule as built at `e88d50c`, `SPEC.md:246`, `SPEC.md:669`, `SPEC.md:889`):** **Verified correct** against `e88d50c:crates/rpl-tsa/src/verify.rs:1027-1054`. `check_issuer` rejects malformed or repeated `BasicConstraints`, `KeyUsage`, and `ExtendedKeyUsage` extensions on `I`, accepts an absent EKU, and ignores criticality when EKU is present (`Ok(Some((_, eku)))`) while requiring `KP_TIME_STAMPING` or `ANY_EXTENDED_KEY_USAGE`.
- **Departure 6 (§21 CA expiry dates and post-expiry backdating clause, `SPEC.md:590`, `SPEC.md:891`):** **Verified correct.** All six dates match the orchestrator-verified CA expiry dates (`2032-06` to `2041-07`: DigiCert `2038-01`, Sectigo `2041-03`, GlobalSign `2041-07`, Microsoft `2035-11`, Certum `2036-05`, IdenTrust (TrustID Timestamping CA 6) `2032-06`). The added clause (`and after expiry, until that ParamChange, it can still mint tokens whose genTime is backdated into the CA's validity`) is technically accurate against `crates/rpl-tsa/src/verify.rs`: offline verification checks `genTime` only against `S`'s and `I`'s validity periods (never wall-clock time), so a compromised CA key retains backdating capability until a `ParamChange` removes its pin — worth keeping as written.

### 2. Four new Appendix A rows (`SPEC.md:694-697`)

All four match the code at `origin/main` (`c416c33`) and are marked `*the orchestrator's reading*`:
- `MAX_STATE_KEY_FILE`: **4096 bytes** (`crates/rpl-publisher/src/bin/rpl-publisher.rs:65,487-493,506-513`, exit 1, single zeroized allocation; D64).
- `MAX_STATE_FILE_LEN`: **64 MiB** (`crates/rpl-publisher/src/file_state.rs:14,52-57`, transient exit 2, never scans from index 0; D62).
- `MAX_VERIFIER_LEN`: **128 characters** (`crates/rpl-tlog/src/scan_state.rs:84,196-203`, printable ASCII, no leading/trailing space; D62).
- `MAX_BINDING_FIELD_LEN`: **255 bytes** (`crates/rpl-tlog/src/scan_state.rs:86-90,215,300-305`, FIPS 204/205 context limit, scanner refuses unencodable state; D62).

### 3. Attribution & 4. New issues / hygiene

- Attribution is consistent across Header, §7.1–§7.3, §7.5, §7.8, §21, §22, Appendix A, Appendix G, and Appendix K; nothing chosen by the orchestrator reads as a CTO ruling.
- No new defects or public-repo hygiene issues were introduced in `b359fdd`.

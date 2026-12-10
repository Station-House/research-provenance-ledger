# Confirmation: SPEC v0.3.4 (seal records A′, D55–D58)

**Reviewed:** `SPEC.md` at `c7942b9` (merged at `65df8de`, branch `confirm`)  
**Verdict:** **Confirm — ready to tag `spec-v0.3.4`.**  
0 blockers, 4 minors. The CTO's seal-record design (**A′**) cleanly closes B1, B2, and B3, all previous major and minor findings (M1–M3, m1–m3) are resolved, and no stale window or token-record language remains. The four minors below (m1–m4) are small wording tightenings that can be applied directly before tagging without another review round.

---

## 1. Confirmation of A′ (seal records)

### Adversarial checklist

1. **Seal record for an inconsistent root:** Rejected. §7.2 requires `S` to be consistent with the log (O27: `S`'s root equals the log's root at `size(S)` under the covering mirrored checkpoint `M`). Together with §7.8's `size > 0` genesis inclusion check, an inconsistent root or empty `size = 0` tree cannot become a seal.
2. **Two seal records for one size (or out-of-order sizes):** Handled. §7.2 specifies that the first valid seal record for a size in log order counts and that valid seal records must name strictly increasing sizes in log order; any later record for the same or a smaller size is ignored and raises an alarm. Because only the log key can sign kind 3, a duplicate-size or non-increasing pair is self-verifying proof of operator misbehavior. *(Note: enforcing "first valid" / "strictly increasing" requires scanning seal records in log order; see m1.)*
3. **Record whose tokens are partly invalid:** Handled in intent — `crates/rpl-tsa` verifies the tokens and requires at least `P_k_tsa` distinct authorities (first valid per authority, by name), ignoring invalid tokens — which is also resilient to future verifier tightening. One small wording conflict remains in §7.2 between *"it carries at most one token per authority"* and *"first valid token per authority, by name"* (see **m1**).
4. **Operator withholding or delaying seal records:** Times can only shift later, never earlier (honest TSAs cannot backdate before `S` existed). O3 unpredictability safety holds, and O9a accusations only tighten against the operator on omitting seals. §7.2 now accurately states the real liveness/deadline effects (tightly chosen O3 rounds can be pushed out of window; O9b/O21 deadlines shift later; relying parties alarm locally under O9a past `merge_deadline + P_clock_skew`; §7.3 alarms past `P_seal + P_mmd`).
5. **Mirror advancing without seal records:** Handled. §7.3 treats batch checkpoints as unverified on their own, and its liveness alarm explicitly counts valid seal records in the TSA phase (`"no new seal, which in the timestamp-authority phase means no new valid seal record, D57"`).
6. **Non-operators (cannot sign kind 3):** Blocked under `A-sig`. Kind-3 signatures bind the genesis pin, origin, key-ID domain, context prefix, and signature kind `3` (§7.8); tokens anywhere else in the log or out of band never count; and because there is no window, third parties cannot truncate anything via a mirror.

### Closure of B1–B3 and latency / `P_mmd` check

- **B1 closed:** Eliminating the window eliminates the circular "next mirrored seal" boundary, unattested-mirror-entry ambiguity, and open-mirror batch-checkpoint truncation (D53 × D57).
- **B2 closed:** Under A′, the worst-case honest path from `sequenced_at` to a mirrored checkpoint covering the seal record is `P_seal_max` (next seal tick) + TSA token fetch + `P_batch` (next batch covering the appended seal record) + mirror publication. A seal is therefore final shortly after it is taken (no second `P_seal` wait), `P_seal_max < P_mmd` holds, and `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` holds. Stating the explicit TSA-phase margin (`token fetch + P_batch + mirroring`) in §7.2, §7.5, and Appendix A is captured in **m2**.
- **B3 closed:** Because a seal's checkpoint and tokens live in a single kind-3-signed leaf inside the Merkle tree, editing the operator-hosted mirror (D49) cannot change a seal's tokens or times without forking the log, which returning clients detect via ordinary Merkle consistency.

---

## 2. Resolution of prior findings & staleness check

| Finding | Status | Notes |
|---|---|---|
| **B1, B2, B3** | Resolved | Closed by A′ (seal records, kind 3) in Header, §7.1–§7.3, §7.8, O23, §22 (D57), Appendix G. |
| **M1** | Resolved | Compromised/retired-pin residual, offline validity behavior, historical verification under the active `P_tsa_list`, and `ParamChange` preservation of D55/D56/D58/`3 ≤ P_k_tsa ≤ m ≤ 64` added in §7.2, §7.5, §21. |
| **M2** | Resolved | `0 ≤ m ≤ 64`, genesis documentation of stated accuracy, and explicit within- and cross-authority hash distinctness added in §7.8; `TSTInfo.accuracy` non-rejection stated in §7.2; D55/D58 auditability stated in §21. |
| **M3** | Resolved | Stale `*the orchestrator's reading*` markers removed in §7.5 and §7.6; §7.8 scoped to `rpl-tlog` 0.4.0 (`genesis-v2.txt`); §7.1 coverage note updated for `rpl-tlog` v0.3/v0.4.0, `rpl-tsa` v0.1.0, `rpl-log-worker` v0.1.0. |
| **m1** | Resolved | Header line 11 updated to `v0.3.2 and v0.3.3` (`docs/reviews/spec-v0.3.3/`) and `Appendices B–G`. |
| **m2** | Resolved | Appendix G updated with `§22`, `§7.2`, `Header`, `§7.5`, `§7.6`, DER tolerances, and review-fix row; §21 line 571 cites `D58`. |
| **m3** | Resolved | `A-clock` ("true attestation time"), §7.1 ("Seals"), and O23 aligned with D56/D57. |
| **Staleness** | Clean | No leftover `token record`, token-boundary `window`, or `"next mirrored seal"` language anywhere in `SPEC.md`. |

---

## Blockers

None.

---

## Minors

### m1. Reconcile "at most one token per authority" vs. "first valid token per authority" in §7.2 (plus `0 < size(S) ≤ leaf_index`, token cap, and log-order scanning)

**Location:** `SPEC.md` §7.2 (line 176).

**Problem:** Line 176 states: *"A seal record is valid if its kind-3 signature verifies, `S` is consistent with the log (O27: its root is the log's root at its size), it carries at most one token per authority, and at least `P_k_tsa` of its tokens verify under the authorities' pins (first valid token per authority, by name; `crates/rpl-tsa`)."*
- Requiring *"it carries at most one token per authority"* as a verifier validity condition conflicts with *"first valid token per authority, by name"* (and is ambiguous for invalid/unparseable tokens, which have no verified authority). Moving *"all valid, at most one per authority"* to the sequencer's append check while letting verifiers deterministically take the first valid token per authority (`crates/rpl-tsa`, up to `MAX_TOKENS`) cleanly specifies partly invalid and duplicate tokens and matches O23.
- Stating `0 < size(S) ≤ leaf_index`, clarifying that strictly increasing sizes compare against earlier *valid* seal records in log order, and noting that checking that rule requires scanning seal records in log order (with any duplicate-size, non-increasing, or inconsistent-root kind-3 seal record serving as self-verifying proof of operator misbehavior) closes every corner case for `crates/rpl-tlog`.

**Exact replacement wording (§7.2, line 176):**
Replace:
> `in the timestamp-authority phase, after taking a seal S the operator fetches its tokens and hands them to the sequencer (an operator-only request), which verifies them and appends one **seal record**: S's checkpoint (origin, size, root) and its tokens, signed with the log key under signature kind 3 (§7.1). Only the log key can sign a seal record, so nobody else can create one. A seal record is valid if its kind-3 signature verifies, S is consistent with the log (O27: its root is the log's root at its size), it carries at most one token per authority, and at least P_k_tsa of its tokens verify under the authorities' pins (first valid token per authority, by name; crates/rpl-tsa). **S is a seal exactly when the log holds a valid seal record for it; the first valid seal record for a size, in log order, is the one that counts, and seal records must name strictly increasing sizes in log order** (a later record for the same or a smaller size is ignored and raises an alarm, since only the operator could have caused it).`

with:
> `in the timestamp-authority phase, after taking a seal S the operator fetches its tokens and hands them to the sequencer (an operator-only request), which verifies that they are all valid (at most one per authority, at least P_k_tsa) and appends one **seal record**: S's checkpoint (origin, size, root) and its tokens, signed with the log key under signature kind 3 (§7.1, §7.8). Only the log key can sign a seal record, so nobody else can create one. A seal record at index leaf_index is valid if its kind-3 signature verifies, 0 < size(S) ≤ leaf_index, S is consistent with the log (O27: its root is the log's root at its size), its token count is within crates/rpl-tsa's MAX_TOKENS cap, and at least P_k_tsa distinct authorities verify under the authorities' pins taking the first valid token per authority by name (crates/rpl-tsa; invalid or duplicate-authority tokens are ignored). **S is a seal exactly when the log holds a valid seal record for it; scanning valid seal records in log order, the first valid seal record for a size is the one that counts, and each must name a size strictly larger than every earlier valid seal record** (a later record for the same or a smaller size, or any kind-3 seal record with an inconsistent root, is ignored and raises an alarm as self-verifying proof of operator misbehavior, since only the log key can sign kind 3).`

---

### m2. State the explicit TSA-phase `P_mmd` margin (`token fetch + P_batch + mirroring`)

**Locations:** `SPEC.md` §7.2 (line 176), §7.5 (line 201), Appendix A (lines 645–646).

**Problem:** Under A′, a seal record must be appended in a subsequent batch (`≤ P_batch`) before a covering checkpoint is mirrored, so worst-case honest latency from `sequenced_at` to a final mirrored seal is `P_seal_max + token fetch + P_batch + mirroring`. Stating that margin explicitly keeps operators from sizing `P_mmd` too tightly around `P_seal_max` (especially since `P_batch` is operator-only up to `P_seal_min`).

**Exact replacement wording:**
- **§7.2 (line 176):**
  Replace:
  > `(normally within P_batch of the operator's request, so a seal is final shortly after it is taken, and P_seal_max < P_mmd with margin still suffices).`
  with:
  > `(normally within token fetch time plus P_batch plus mirroring, so a seal is final shortly after it is taken, and P_seal_max < P_mmd with that margin still suffices).`
- **§7.5 (line 201):**
  Replace:
  > `so P_mmd always leaves headroom for sealing, attestation and mirroring`
  with:
  > `so P_mmd always leaves headroom for sealing, attestation — in the timestamp-authority phase, token fetch plus P_batch for the seal record — and mirroring`
- **Appendix A (line 645):**
  Replace:
  > `P_seal_max < P_mmd with attestation/mirroring margin, confirmed by the CTO, 2026-12-10, D58`
  with:
  > `P_seal_max < P_mmd with attestation/mirroring margin — token fetch + P_batch + mirroring in the timestamp-authority phase — confirmed by the CTO, 2026-12-10, D58`

---

### m3. Fix signature-kind cross-reference in §7.2 (`§7.1` → `§7.1, §7.8`) and list seal records in `A-hash, A-sig`

**Locations:** `SPEC.md` §7.2 (line 176, included in m1's replacement above), §6 (`A-hash, A-sig`, line 147), Appendix G (line 786).

**Problem:**
- §7.2 line 176 cites `(§7.1)` for signature kind 3, whereas signature kinds `1`–`3` are defined in **§7.8**.
- §6 `A-hash, A-sig` (line 147) still reads `the log's own key (checkpoints and receipts)`, omitting seal records even though §7.1 (line 168) and §7.8 (line 227) now list checkpoints, receipts, and seal records.

**Exact replacement wording:**
- **§6 (`A-hash, A-sig`, line 147):**
  Replace:
  > `the log's own key (checkpoints and receipts)`
  with:
  > `the log's own key (checkpoints, receipts and seal records, D57)`
- **Appendix G (line 786, `Where` column):**
  Replace `Header, §6 (A-clock), §7.1–§7.3, §7.8, O23, §22` with `Header, §6 (A-clock, A-sig), §7.1–§7.3, §7.5, §7.8, O23, §22, Appendix A` (if m2 is also applied).

---

### m4. Clarify §7.3's "mirrored seal equal to or extending it" for the TSA phase

**Location:** `SPEC.md` §7.3 (line 185).

**Problem:** In the TSA phase, a mirrored checkpoint `M` covers the seal record `R` for seal `S` (`size(S) ≤ leaf_index(R) < size(M)`). Entries in `[size(S), size(M))` are covered by `M` on the mirror but are **not** sealed by `S`. Clarifying that a served checkpoint is verified only once a mirrored checkpoint covers a valid seal record for a seal `S` equal to or extending that served checkpoint prevents treating `M` itself as sealing entries beyond `size(S)`.

**Exact replacement wording (§7.3, line 185):**
Replace:
> `until a mirrored **seal** equal to or extending it is checked against the mirror`
with:
> `until a mirrored **seal** equal to or extending it is checked against the mirror (in the timestamp-authority phase, a mirrored checkpoint covering a valid seal record whose sealed checkpoint `S` equals or extends the served checkpoint, §7.2)`

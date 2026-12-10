# Review of SPEC v0.3.4 (timestamp-authority rulings D55–D58)

**Reviewed:** `SPEC.md` at `4a321d3` (diff against `origin/main` / `spec-v0.3.3`)  
**Verdict:** **Hold — request changes before tagging `spec-v0.3.4`.**  
D55, D56, and D58 are sound rulings and need only invariant/residual completions and staleness fixes (M1–M3, m1–m3). However, the orchestrator's reading of **D57's window rule** has three blocking defects (B1–B3): a circular / ill-defined window boundary with missing Merkle-consistency and open-mirror guards (B1); a two-seal finality latency that breaks `P_mmd > P_seal_max`, O9a local alarms, and O3's `P_beacon_lag` coupling while misstating the window's wall-clock bound (B2); and mirror-list mutability under an operator-hosted mirror (D49) that lets the operator rewrite historical `T_ckpt`/`T_late` without forking the log and without detection by returning clients pinning the last mirror head (B3). B2's TSA-phase parameter couplings and the choice of Path A (in-log seal boundary, recommended) vs. Path B (mirror-defined boundary + explicit D49 residual) in B3 require CTO confirmation.

---

## Summary of findings

| ID | Severity | Area | Issue |
|---|---|---|---|
| **B1** | Blocker | §7.2, §7.3, §22 (D57) | Circular "next mirrored seal" boundary; unattested mirror entries; missing `S → S_next` consistency, strict size, and sequencer-only token rules; open-mirror batch-checkpoint truncation (D53 × D57) |
| **B2** | Blocker | §7.2, §7.5, §7.6, §4.1, §21, §22 (D58), App. A | Two-seal finality breaks `P_mmd > P_seal_max` (false O9a local alarms) and `P_beacon_lag`; §7.2 falsely claims the window bounds fetch delay to `P_seal_max` and misstates O3/O9a effects |
| **B3** | Blocker | §7.2, §7.3, §21 | Under an operator-hosted mirror (D49), deleting seals or inserting historical batch checkpoints rewrites `T_ckpt`/`T_late` and strips seal status **without forking the log**, defeating returning-client head pinning |
| **M1** | Major | §7.2, §7.5, §21 | D56 compromised/retired-pin residual unstated (offline validity allows backdating until `ParamChange` + `P_param_delay`); `ParamChange` non-retroactivity and D55/D56/D58 invariant preservation missing |
| **M2** | Major | §7.2, §7.8, §21 | D58 missing from §7.8; D55/D58 residuals and `rpl-tsa` non-enforcement of per-token `TSTInfo.accuracy` missing from §21; `m ≤ 64` cap missing from §7.8 (`crates/rpl-tsa` rejects `m > 64`) |
| **M3** | Major | §7.1, §7.5, §7.6, §7.8 | Stale `*the orchestrator's reading*` markers in §7.5 and §7.6; §7.8 prematurely states `crates/rpl-tlog/src/genesis.rs` specifies format 2 while it still implements format 1; §7.1 coverage note stale |
| **m1** | Minor | Header | Stale header text (`Appendices B–F`, omits `v0.3.3` review/confirmation) |
| **m2** | Minor | Appendix G, §21 | Appendix G omits `§22` on all rows, `§7.2` on D56, `Header` on D58, `§7.5`/`§7.6` and DER tolerances on D58 confirmed readings; §21 omits `, D58` citation |
| **m3** | Minor | §6 (`A-clock`), §7.1, §20 (O23) | O23, §7.1 "Seals", and `A-clock` not explicitly aligned with D56/D57 logged-token selection and attestation-time semantics |

---

## Blockers

### B1. Circular / ill-defined D57 window boundary, missing consistency/strict-size/spam rules, and open-mirror batch-checkpoint truncation

**Locations:** `SPEC.md` §7.2 (line 176), §7.3 (line 185), §22 (D57, line 632).

**Adversarial analysis:**
1. **Circularity and retroactive window expansion ("next mirrored seal"):** §7.2 defines `S`'s attestations as valid token records at `[size(S), size(next mirrored seal))`, defines "`S` counts as a seal only if they number at least `P_k_tsa`", and concludes "A seal's time is therefore final once the next seal is mirrored." At the moment a checkpoint `C_{i+1}` is mirrored, its own tokens (which must be logged at indices `≥ size(C_{i+1})`) are not committed in any mirrored checkpoint, so `C_{i+1}` does not yet count as a seal.
   - If closing `C_i`'s window requires `C_{i+1}` to itself be a verified/final seal, the definition is unfounded and **no seal ever becomes final**.
   - If a mirror lists `C_1, C_2, C_3` and `C_2` ends up with `< P_k_tsa` valid tokens in `[size(C_2), size(C_3))`, skipping non-seal `C_2` expands `C_1`'s window to `[size(C_1), size(C_3))` — admitting tokens for `C_1` logged **after `C_2`** and retroactively changing `T_ckpt(C_1)` and `T_late(C_1)` for any verifier that treated `C_2` as closing `C_1`!
2. **Same-size conflicting checkpoints and missing consistency/inclusion checks:** The rule does not require `size(C_{i+1}) > size(C_i)`, a Merkle consistency proof `C_i → C_{i+1}` (O27), or inclusion proofs of the scanned leaves in `C_{i+1}`.
   - If the mirror repeats a checkpoint at the same size `n`, `[n, n)` collapses to empty.
   - Without checking consistency `S → S_next` (and leaf inclusion in `S_next`), tokens for a conflicting same-size checkpoint `S_B = (origin, n, root_B)` logged inside the real log's `[n, n_next)` could be misread as attesting `S_B` (with consistency `S → S_next`, O27 guarantees a unique root at size `n`, and matching `(origin, size, root)` ensures tokens for `S_B` are ignored when verifying `S_A`).
3. **Open-submission mirror truncation / DoS via batch checkpoints (D53 × D57):** Under D53 (§7.1), a seal in the TSA phase is syntactically identical to a batch checkpoint (signed every `P_batch` seconds with the same composite log key, carrying no witness cosignature). On any independent mirror that accepts submissions from arbitrary parties, **anyone holding an intermediate batch checkpoint `B`** can submit `B` to the mirror immediately after `S_1`, prematurely closing `S_1`'s window — either killing `S_1` (`< P_k_tsa` tokens) or chopping off tokens `P_k_tsa + 1 .. m` to bias `T_ckpt(S_1)` and `T_late(S_1)`.
4. **Token-record spam and `rpl-tsa`'s `MAX_TOKENS = 256` cap:** §7.2 does not state that token records are sequencer-only, nor how `rpl-tlog` handles invalid/unrelated token records inside `[size(S), size(S_next))`. If non-operators could submit entries carrying the token-record tag, an attacker could inject late tokens from unlogged authorities (shifting `T_ckpt`/`T_late` forward, potentially breaking O3 or framing the operator under O9a) or flood `> 256` invalid token records for `S` to hit `rpl_tsa::limits::MAX_TOKENS = 256` and cause `TooMany("tokens")` to reject valid tokens for `S`.
5. **Unattested mirror entries and mirror-liveness gaming:** If the operator mirrors checkpoints `C_1, C_2, ...` while withholding tokens (`< P_k_tsa`), a mirror monitor that merely checks "did the mirror publish a new checkpoint?" stays silent even though no valid seal is being produced. A mirror-listed checkpoint with `< P_k_tsa` valid tokens in its window must still close the prior checkpoint's window, must be rejected as a seal, must not satisfy §7.3's mirror-liveness check, and must raise a verifier/monitor alarm.

**Exact replacement wording:**
*(See combined replacement wording for §7.2 and §7.3 under **B3**, which resolves B1, B2, and B3 together cleanly under either Path A [in-log seal boundary, recommended] or Path B [mirrored-checkpoint boundary].)*

In addition, update **§22 (D57, line 632)** to match whichever path is chosen:
- **Path A (recommended):**
  > `| D57 | In the timestamp-authority phase only logged tokens count toward a seal's time: the first valid token per authority among the seal's token records logged before the next seal boundary | the CTO (2026-12-10), confirming the orchestrator's reading (the in-log boundary window is the orchestrator's reading) |`
- **Path B (minimal):**
  > `| D57 | In the timestamp-authority phase only logged tokens count toward a seal's time: the first valid token per authority among the seal's token records logged before the next strictly larger mirrored checkpoint | the CTO (2026-12-10), confirming the orchestrator's reading (the window is the orchestrator's reading) |`

---

### B2. Two-seal finality breaks `P_mmd > P_seal_max`, O9a local alarms, the relying-party gate, and O3's `P_beacon_lag` bound — and §7.2 misstates the window's wall-clock and O3/O9a effects

**Locations:** `SPEC.md` §7.2 (line 176), §7.5 (line 201), §7.6 (line 206), §4.1 (XF, line 91), §21 (line 572), §22 (D58, line 633), Appendix A (lines 645–646, 650).

**Adversarial & latency analysis:**
1. **`P_mmd > P_seal_max` fails O9a local alarms in the TSA phase:**
   - Suppose `P_seal = P_seal_max = 10 min` and `P_mmd = 12 min` (valid under `P_seal_max < P_mmd`).
   - Record `e` is sequenced at `t = 0` (just after `S_0`) with `merge_deadline = 12 min`.
   - Honest operator cuts and mirrors `S_1` (containing `e`) at `t = 10 min` and logs `S_1`'s TSA tokens right after `size(S_1)`. Under D57, relying parties treat `S_1` as **unverified** until `S_2` is mirrored.
   - `S_2` (which commits `[size(S_1), size(S_2))`) is cut and mirrored at `t = 20 min`.
   - At `t = 12 min + P_clock_skew`, relying parties see **no verified mirrored seal** containing `e` and fire **O9a's local alarm against an honest operator**!
   - Therefore, in the TSA phase, `P_mmd` MUST satisfy **`P_mmd > 2·P_seal_max` (with attestation and mirroring margin)**. (`P_mmd > P_seal_max` suffices only in the witnessed phase, where witness cosignatures travel on `S_1` itself.)
2. **Three errors in §7.2's window-bias sentence:**
   §7.2 currently claims:
   > *"The window also bounds how late the operator itself can fetch tokens to at most one seal period, which can only make `T_ckpt` and `T_late` later (O3's lower bound stays safe; O3's upper bound and O9a's deadline loosen by at most `P_seal_max`, and the latter only against the operator)."*
   - **Error 1 (not a wall-clock bound):** `[size(S), size(S_next))` is a **log-index** window, not a wall-clock bound. An adversarial or stalled operator can wait arbitrarily long (`Δ >> P_seal_max`) before fetching tokens for `S` and mirroring `S_next`; only operational liveness / O9a (`P_mmd`), not the window rule itself, discourages delay.
   - **Error 2 (O3 lower-bound liveness & `P_beacon_lag`):** While delaying token fetches (or cherry-picking a later token set fetched at `t_0 + Δ` instead of `t_0`, or withholding `S_1`'s tokens so `e`'s first seal slips to `S_2`) can never backdate `T_ckpt`/`T_late` or let an invalid past beacon round pass O3's lower bound (safety holds), it **can retroactively invalidate an honest contributor's valid O3 record**! A submitter at `t_0` who picks `round_time(r)` just past `t_0 + P_seal_max + 2·P_clock_skew + 1 s` (per §7.6) is invalidated if `S_1`'s tokens are fetched late in `[size(S_1), size(S_2))` — or if an adversarial operator sees `round_time(r)` pass and then fetches fresh tokens for `S_1` (or withholds `S_1`'s tokens so `e` falls into `S_2`), **with zero O9a fault as long as the resulting seal lands before `merge_deadline`!** Conversely, if honest submitters buffer against late token fetching across `S_1`'s window (`2·P_seal_max`), then when `S_1` is cut and attested immediately after submission, the record violates O3's upper bound unless **`P_beacon_lag > 2·P_seal_max + 2·P_clock_skew + 1 s`** in the TSA phase (which is automatically satisfied if `P_beacon_lag > P_mmd + 2·P_clock_skew + 1 s` with `P_mmd > 2·P_seal_max`).
   - **Error 3 (other `T_ckpt` deadlines & token withholding under O9a):** Delaying `T_ckpt(S)` also shifts `O9b` and `O21` deadlines later and weakens `G6` freshness. For O9a, fetching late tokens for `S_0` (which *omits* a receipted record `e`) does work only against the operator; however, **withholding tokens** for consecutive checkpoints `S_1..S_{k-1}` that *include* `e` before finally attesting `S_k` past `merge_deadline` triggers only local alarms during the stall and leaves no third-party-verifiable O9a proof once `S_k` is mirrored (because `S_k` includes `e` and `S_0` had `T_ckpt(S_0) ≤ merge_deadline`).
3. **XF preregistration & relying-party gate wording:** §4.1 (XF) and §21 (unsealed batch window) tell users to wait for a "mirrored seal" (implied latency `P_seal`). In the TSA phase, a relying party or preregistration revealer must wait for a **verified (final)** mirrored seal — up to `2·P_seal` — because before the next boundary is mirrored, `S_1` is unverified and can still fail to become a seal if the operator withholds its tokens.

**Exact replacement wording:**

- **§7.5 (line 201):**
  Replace:
  > `` `P_seal_max < P_mmd` (*the orchestrator's reading*, so `P_mmd` always leaves headroom for sealing and mirroring) ``
  with:
  > `` `P_seal_max < P_mmd` in the witnessed phase (confirmed by the CTO, 2026-12-10, D58) and `2·P_seal_max < P_mmd` in the timestamp-authority phase (*the orchestrator's reading*, so `P_mmd` always leaves headroom for sealing, token logging and the closing seal under D57, and mirroring) ``

- **§7.6 (line 206):**
  Replace:
  > `` Because `T_late(record)` and `T_ckpt(record)` come from the record's first **seal** (not its batch checkpoint), submitters must choose `r` past the next seal, and `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` (*the orchestrator's reading*; note: choosing `P_beacon_lag > P_mmd + 2·P_clock_skew + 1 s` also tolerates sealing delayed up to `merge_deadline`). ``
  with:
  > `` Because `T_late(record)` and `T_ckpt(record)` come from the record's first **seal** (not its batch checkpoint), submitters must choose `r` past the next seal (and its token-collection window in the timestamp-authority phase, §7.2): `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` in the witnessed phase (confirmed by the CTO, 2026-12-10, D58) and `P_beacon_lag > 2·P_seal_max + 2·P_clock_skew + 1 s` in the timestamp-authority phase (*the orchestrator's reading*; note: choosing `P_beacon_lag > P_mmd + 2·P_clock_skew + 1 s` covers both phases and also tolerates sealing delayed up to `merge_deadline`). ``

- **Appendix A (lines 645–646, 650):**
  Replace lines 645–646 and 650 with:
  > `| P_seal_min / P_seal_max | **Hard bounds** on P_seal (P_seal_min also upper-bounds P_batch; P_seal_max < P_mmd in the witnessed phase, confirmed by the CTO, 2026-12-10, D58, and 2·P_seal_max < P_mmd in the timestamp-authority phase under D57, *the orchestrator's reading*, each with attestation/mirroring margin) | TBD |`
  > `| P_mmd | Maximum merge delay, from a receipt's sequenced_at to a verified mirrored seal that includes the record (O9a); > P_seal_max in the witnessed phase (confirmed by the CTO, 2026-12-10, D58) and > 2·P_seal_max in the timestamp-authority phase under D57 (*the orchestrator's reading*) | TBD |`
  > `| P_beacon_lag | Furthest future beacon round a record may name (> P_seal_max + 2·P_clock_skew + 1 s in the witnessed phase, confirmed by the CTO, 2026-12-10, D58; > 2·P_seal_max + 2·P_clock_skew + 1 s in the timestamp-authority phase under D57, *the orchestrator's reading*; note: > P_mmd + 2·P_clock_skew + 1 s covers both and tolerates sealing delayed up to merge_deadline) | TBD |`

- **§4.1 (XF, line 91):**
  Replace:
  > `Mitigation: optional preregistration — **revealed only after the commitment is in a mirrored seal**, not merely a receipt or batch checkpoint`
  with:
  > `Mitigation: optional preregistration — **revealed only after the commitment is in a verified mirrored seal** (in the timestamp-authority phase, finalized by the next seal boundary, §7.2), not merely a receipt, batch checkpoint, or unfinalized TSA checkpoint`

- **§21 (line 572):**
  Replace:
  > `- **Unsealed batch window (D53):** between P_batch and the next mirrored seal (P_seal), batch checkpoints carry no witness or TSA attestation and provide neither G1 non-equivocation, nor G6 timestamps, nor O3 anchors, nor liveness; any party acting on log state must wait for a mirrored seal.`
  with:
  > `- **Unsealed batch window (D53, D57):** between P_batch and the next verified mirrored seal (up to P_seal in the witnessed phase, and up to 2·P_seal in the timestamp-authority phase until the next seal boundary closes the token window, §7.2), batch checkpoints and unfinalized TSA checkpoints provide neither G1 non-equivocation, nor G6 timestamps, nor O3 anchors, nor liveness; any party acting on log state must wait for a verified mirrored seal.`

---

### B3. Under an operator-hosted mirror (D49), mirror-defined D57 windows let the operator rewrite `T_ckpt`/`T_late` and strip seal status without forking the log

**Locations:** `SPEC.md` §7.2 (line 176), §7.3 (lines 185–186), §21 (line 568).

**Adversarial analysis:**
Under D49 (the v1 launch configuration before partners exist), the operator administers the checkpoint mirror (`A-mirror` does not hold). Because D57's window `[size(S), size(next mirrored seal))` is defined by the mirror's list rather than committed inside the log:
1. **Window expansion without a log fork:** On a single completely linear, unforked log, the operator can log late tokens for `S_1` at index 1200 (an hour later) and **delete `S_2..S_{12}`** from its mirror, leaving `[S_1, S_{13}]`. `S_1 → S_{13}` is a valid consistency proof, yet `S_1`'s window silently expands from `[100, 200)` to `[100, 1300)`, admitting the late tokens and rewriting `T_ckpt(S_1)` and `T_late(S_1)`.
2. **Window truncation / seal stripping without a log fork:** Because the operator signs a batch checkpoint `B` every `P_batch` seconds on the same linear log, it can **insert a historical batch checkpoint `B`** between `S_1` and `S_2` on its mirror (`[S_1, B, S_2]`). `S_1 → B → S_2` is 100% consistent, yet `S_1`'s window shrinks to `[size(S_1), size(B))`, dropping tokens after `size(B)` (biasing `T_ckpt`/`T_late`) or reducing `S_1` below `P_k_tsa` (stripping `S_1` of seal status entirely and shifting its records onto `S_2`).
3. **Breaks returning-client head pinning (§7.3, §21):** §7.3 and §21 explicitly claim *"a returning client that pinned a head detects a rewrite of what it saw"*. A client that pins only the last mirror head (`S_2`, advancing to `S_{13}`) checks `S_2 → S_{13}` — which **succeeds** — and never detects that `S_2` was deleted or `B` was inserted! Two verifiers holding the **identical log root** (no split view of the log!) compute **different `T_ckpt` and `T_late`**.

**Two fix paths (with exact replacement wording):**

#### Path A (Recommended — closes B1, B3, and open-mirror DoS structurally): In-log seal boundaries
Anchor TSA-phase seal boundaries inside the Merkle tree itself via a sequencer-signed `SealBoundary` entry logged at index `size(S)` (carrying `S`'s `(origin, size, root)` and composite signature, verified consistent with any covering mirrored checkpoint). Then `S`'s window is `[size(S), size(next SealBoundary))` — **a pure function of the log prefix**, completely independent of the mirror's historical list! Once any mirrored checkpoint of size `> size(next SealBoundary)` covers it:
- deleting/inserting mirror entries cannot alter any seal's window, `T_ckpt`, or `T_late` without forking the log itself;
- returning clients pinning only the latest mirror head immediately detect any rewrite via ordinary Merkle consistency;
- open-submission mirrors cannot truncate `S`'s window by submitting an intermediate batch checkpoint `B` (since `B` has no `SealBoundary` at `size(B)`).

**Exact replacement wording for Path A:**

- **§7.2 (Attestations, replacing the D57 sentences in line 176):**
  > **Only logged tokens count (D57):** in the timestamp-authority phase, every seal `S` (size `n > 0`) is marked in the log by a sequencer-only **seal-boundary record** at leaf index `n` carrying `S`'s canonical checkpoint text and composite log signature (checked consistent with the covering mirrored checkpoint by O27, with `size == leaf_index`), and every TSA token is appended as a sequencer-only **token record** naming `(origin, size, root)` and carrying the token's DER bytes. A seal `S`'s attestations are the valid token records matching `S` (same origin, size and root) at log indices `[size(S), size(S_next))` — from `S`'s boundary up to the next seal-boundary record `S_next` (`size(S_next) > size(S)`) in the log, verified included under a mirrored checkpoint `M` with `size(M) > size(S_next)` (and `S → S_next → M` consistent by O27) — taking the first valid token per authority (by name) in log order. Verifiers filter token records by `(origin, size, root)` before verification and enforce `crates/rpl-tsa`'s per-seal token cap (`MAX_TOKENS`); non-sequencer submissions may not carry the token-record or seal-boundary type tags. `S` counts as a seal only if its valid distinct-authority tokens number at least `P_k_tsa` (otherwise `S_next` still closes `S`'s window, `S` is rejected as a seal, and verifiers/monitors alarm on the unattested boundary); its `T_ckpt` and `T_late` are computed from all of them (the `T_ckpt` and `T_late` bullets below). Both record byte layouts are specified normatively with their implementation in `crates/rpl-tlog`, and tokens are verified by `crates/rpl-tsa`. Tokens fetched outside `[size(S), size(S_next))` or supplied out of band never count, preventing late-token O9a framing against an honest operator; because boundaries live in the log, neither mirror-list edits (D49) nor third-party batch checkpoints (D53) can alter a seal's window without forking the log. A seal's time is final once a mirrored checkpoint covers `S_next` (up to `2·P_seal` from sequencing, requiring `P_mmd > 2·P_seal_max` and `P_beacon_lag > 2·P_seal_max + 2·P_clock_skew + 1 s` in this phase); until then relying parties treat `S` as unverified. The window does not cryptographically cap wall-clock delay before `S_next` is logged (an adversarial or stalled operator can delay token fetches or withhold tokens so `S` fails to become a seal and its entries slip to a later seal, shifting `T_ckpt` and `T_late` forward — never backward — which preserves O3 unpredictability safety but can invalidate honest submitters' O3 rounds, shift `O9b`/`O21` deadlines, weaken `G6` freshness, and delay verification until O9a local alarms fire; late tokens on a seal omitting a receipted record only tighten O9a against the operator). (The in-log boundary window rule and TSA-phase parameter couplings are *the orchestrator's reading* of D57.)

- **§7.3 (line 185):**
  Replace:
  > `and treats a served checkpoint as unverified until a mirrored **seal** equal to or extending it is checked against the mirror, alarming if a served checkpoint stays uncovered (or the mirror produces no new seal) past P_seal + P_mmd.`
  with:
  > `and treats a served checkpoint as unverified until a **verified** mirrored **seal** equal to or extending it is checked against the mirror (in the timestamp-authority phase, finalized by a covering mirrored checkpoint past the next seal boundary, §7.2), alarming if a served checkpoint stays uncovered (or the mirror produces no new verified seal, or a seal boundary fails to reach P_k_tsa tokens) past P_seal + P_mmd.`

#### Path B (Minimal fallback — if keeping mirror-defined boundaries with no new record type):
If the CTO prefers not to add a `SealBoundary` record type and keeps mirror-defined windows:
- **§7.2 (replacing the D57 sentences in line 176):**
  > **Only logged tokens count (D57):** every TSA token is appended as a sequencer-only **token record** naming `(origin, size, root)` and carrying the token's DER bytes (non-sequencer submissions may not carry this record type; its byte layout is specified normatively with its implementation in `crates/rpl-tlog`, and tokens are verified by `crates/rpl-tsa`). In the timestamp-authority phase, mirrors accept checkpoint submissions only from the authenticated operator (so third parties cannot submit intermediate batch checkpoints to truncate a window). For two consecutive distinct-size checkpoints `C_i, C_{i+1}` on the mirror (`size(C_{i+1}) > size(C_i)`, verified consistent `C_i → C_{i+1}` by O27), `C_i`'s attestations are the valid token records matching `C_i` (same origin, size and root) at log indices `[size(C_i), size(C_{i+1}))` (proven included in `C_{i+1}`), filtered by `(origin, size, root)` before verification (subject to `crates/rpl-tsa`'s `MAX_TOKENS` cap), taking the first valid token per authority (by name) in log order. `C_i` counts as a seal only if they number at least `P_k_tsa`; if fewer, `C_{i+1}` still closes `C_i`'s window (preventing circularity and retroactive expansion), `C_i` is rejected as a seal (does not count for `T_ckpt`, `T_late`, O9a, `seal_seq`, `P_param_delay`, `P_cert`, or mirror liveness), and verifiers/monitors alarm. `C_i`'s `T_ckpt` and `T_late` are computed from all valid tokens in its window (the `T_ckpt` and `T_late` bullets below). Tokens outside `[size(C_i), size(C_{i+1}))` or supplied out of band never count. Under an independent mirror (`A-mirror`), `C_i`'s time is final once `C_{i+1}` is mirrored (up to `2·P_seal` from sequencing, requiring `P_mmd > 2·P_seal_max` and `P_beacon_lag > 2·P_seal_max + 2·P_clock_skew + 1 s` in this phase); until then relying parties treat `C_i` as unverified. Under an operator-hosted mirror (D49), the operator can rewrite `T_ckpt`/`T_late` or strip seal status without forking the log by inserting historical batch checkpoints or deleting checkpoints from the mirror list; returning clients must pin the sequence of mirrored checkpoint sizes (not only the latest head) to detect mirror-list edits (§7.3, §21). As with any log-index window, an adversarial or stalled operator can still delay token fetches before mirroring `C_{i+1}` or withhold tokens so `C_i` fails to become a seal, shifting `T_ckpt` and `T_late` forward — never backward — which preserves O3 unpredictability safety but can invalidate honest submitters' O3 rounds, shift `O9b`/`O21` deadlines, weaken `G6` freshness, and trigger O9a local alarms. (The window rule and TSA-phase parameter couplings are *the orchestrator's reading* of D57.)
- **§7.3 (line 186) and §21 (line 568):** Append to the D49 residual:
  > `In the timestamp-authority phase (D57), because mirror-defined seal windows depend on the mirror's list of checkpoint sizes, an operator administering the mirror can also widen or narrow historical token windows (altering T_ckpt/T_late or stripping seal status) without forking the log by deleting seals or inserting historical batch checkpoints; returning clients must pin the full sequence of mirrored checkpoint sizes, not only the last head, to detect this.`

---

## Majors

### M1. Compromised/retired TSA pins under D56 & missing `ParamChange` governance invariants

**Locations:** `SPEC.md` §7.2 (line 176), §7.5 (line 201), §21 (lines 565, 567).

**Analysis:**
1. **Compromised or retired certificate pins (D56 residual):** `crates/rpl-tsa` verifies tokens offline without CRL/OCSP checks, requiring only that `genTime` lie within the pinned certificate's `[notBefore, notAfter]` (`verify.rs:368-379`). Consequently:
   - Removing a compromised or retired signing certificate from an authority's 1..=4 pins requires a `ParamChange` taking effect after `P_param_delay` seals.
   - Until that `ParamChange` takes effect, any token signed by a still-pinned certificate with `genTime ∈ [notBefore, notAfter]` continues to count for that authority — **even after `notAfter` has passed in wall-clock time** if a retired key is later compromised and used to forge a backdated `genTime` inside its old validity period.
   - **Is this acceptable as a residual?** Yes, **provided it is explicitly stated**: because D56 counts each authority at most once by name, compromising even all four pins of one authority compromises at most **one** authority (`f_tsa`), which `A-tsa` tolerates while `2·f_tsa < P_k_tsa` (`f_tsa < P_k_tsa` for `T_late`), and D57 prevents non-operators from injecting forged tokens into the log. Retired pins should still be pruned via `ParamChange` once rotation completes so unused keys do not remain live indefinitely.
2. **Non-retroactive verification and `ParamChange` invariants:** §7.2 and §7.5 do not state that:
   - historical seals verify against the `P_tsa_list` and `P_k_tsa` active at their seal size (so pruning a retired/compromised pin via `ParamChange` never invalidates old seals signed by that certificate); and
   - every `ParamChange` updating `P_tsa_list`, `P_k_tsa`, or `P_clock_skew` must preserve D55 (at most one authority per organisation), D56 (1..=4 pins per authority, pairwise-distinct names, no duplicate pin hash within an authority or across authorities), D58 (`P_clock_skew ≥` largest accuracy stated by any authority in the active `P_tsa_list`), and `3 ≤ P_k_tsa ≤ m ≤ 64`. In particular, adding an authority with a larger stated accuracy without raising `P_clock_skew` in the same (or an earlier effective) `ParamChange` would silently violate D58.

**Exact replacement wording:**

- **§7.2 (line 176, after *"once custodians exist, §7.5 applies (`P_k_cust` custodian cosignatures)."*):**
  > `Historical seals verify under the P_tsa_list and P_k_tsa active at their seal size, so removing a retired or compromised pin never invalidates past seals. Every ParamChange updating P_tsa_list, P_k_tsa or P_clock_skew must preserve D55 (distinct organisations), D56 (1..=4 pins per authority, pairwise-distinct names, no hash repeated within an authority or across authorities), D58 (P_clock_skew ≥ the largest accuracy stated by any listed authority), and 3 ≤ P_k_tsa ≤ m ≤ 64. Because verification is offline (no CRL/OCSP; rpl-tsa checks only that genTime lies within the certificate's [notBefore, notAfter]), a compromised or retired pin still counts for its authority until a ParamChange removes it and P_param_delay seals elapse; retired pins should be pruned after rotation completes (§21).`

- **§7.5 (line 201, after *"`P_k_tsa ≥ 3`"*):**
  > `, 3 ≤ P_k_tsa ≤ |P_tsa_list| ≤ 64 (when timestamp authorities are configured), P_clock_skew ≥ the largest accuracy stated by any authority in P_tsa_list (D58), and D55/D56 uniqueness invariants on P_tsa_list`

- **§21 (line 565, appending to the **Classical timestamp authorities** bullet):**
  > `Multi-pin authorities (D56) avoid ParamChange for pre-pinned rotations, but removing a compromised or retired certificate pin still requires a ParamChange plus P_param_delay seals; until effective, any token signed by a pinned certificate with genTime inside its X.509 validity window still counts for that authority (even after wall-clock expiry, as verification is offline without CRL/OCSP). This is bounded to one faulty authority per compromised organisation because D56 counts each authority once by name (tolerated under A-tsa while 2·f_tsa < P_k_tsa) and D57 restricts tokens to the log; retired pins should be pruned via ParamChange once rotation completes.`

---

### M2. D55/D58 gaps in §7.8 and §21, unstated `TSTInfo.accuracy` non-enforcement, and `m ≤ 64` mismatch with `crates/rpl-tsa`

**Locations:** `SPEC.md` §7.2 (line 177), §7.8 (line 224), §21 (line 567).

**Analysis:**
1. **D58 omitted from §7.8:** §7.8 requires recording each authority's legal operator and URL in the genesis documentation (for D55, because code cannot check ownership), but omits recording each authority's **stated accuracy** and confirming `P_clock_skew` covers it (D58), even though genesis does not encode `P_clock_skew`.
2. **D55 and D58 residuals omitted from §21:** §21's *Timestamp-authority phase* bullet states that a pre-custodian operator sets and updates `P_tsa_list`, but does not note that (a) distinct-organisation compliance (D55) cannot be checked in code and relies on public review of the genesis/`ParamChange` documentation, or (b) `crates/rpl-tsa` records `TSTInfo.accuracy` without rejecting tokens whose per-token accuracy exceeds `P_clock_skew` (`verify.rs:165`), so an authority whose actual or per-token accuracy exceeds `P_clock_skew` breaks `A-tsa`'s honest-clock condition (counting toward `f_tsa`).
3. **`m ≤ 64` missing from §7.8:** `crates/rpl-tsa/src/verify.rs` (`validate_authorities`, line 89) rejects `authorities.len() > MAX_AUTHORITIES` (`64`), failing every token if `m > 64`. §7.8 places no upper bound on `m` (a genesis with `m = 65` easily fits in 65,535 bytes), which would create a valid genesis that `rpl-tsa` rejects.
4. **D56 uniqueness wording in §7.8:** *"no hash appears twice anywhere in the list"* is right in intent (preventing both cross-authority double-counting and duplicate pins within one authority's 1..=4 array for canonical encoding), and is clearer when phrased explicitly as both within an authority and across all authorities.

**Exact replacement wording:**

- **§7.2 (line 177, after *"`P_clock_skew` is at least the largest accuracy any authority in `P_tsa_list` states (D58)."*):**
  > `(`crates/rpl-tsa` records per-token `TSTInfo.accuracy` without rejecting on it; an authority whose actual clock error or per-token stated accuracy exceeds `P_clock_skew` counts as faulty toward `f_tsa` under A-tsa.)`

- **§7.8 (line 224):**
  Replace:
  > `- the **timestamp-authority policy**: m authorities, at most one per organisation (D55; recorded with each entry's legal operator and URL in the genesis documentation, since code can't check ownership), each with a 1..=255-byte UTF-8 name without control characters and **one to four** SHA-256 hashes of DER-encoded X.509 signing certificates (D56: a token counts for an authority if its signer certificate matches any of its pins, and the authority still counts once; names are pairwise distinct, and no hash appears twice anywhere in the list) and threshold P_k_tsa (P_k_tsa = 0 when m = 0; 3 ≤ P_k_tsa ≤ m when m > 0, enforcing §7.5's P_k_tsa ≥ 3 hard bound);`
  with:
  > `- the **timestamp-authority policy**: m authorities (0 ≤ m ≤ 64, matching crates/rpl-tsa's MAX_AUTHORITIES), at most one per organisation (D55; each entry's legal operator, URL, and stated accuracy are recorded in the genesis documentation so P_clock_skew can be checked against D58 and ownership audited, since code can't check ownership or numeric Appendix A parameters), each with a 1..=255-byte UTF-8 name without control characters and **one to four** SHA-256 hashes of DER-encoded X.509 signing certificates (D56: a token counts for an authority if its signer certificate matches any of its pins, and the authority still counts once; names are pairwise distinct, and certificate hashes are pairwise distinct both within each authority and across all authorities) and threshold P_k_tsa (P_k_tsa = 0 when m = 0; 3 ≤ P_k_tsa ≤ m when m > 0, enforcing §7.5's P_k_tsa ≥ 3 hard bound);`

- **§21 (line 567, after *"once custodians exist, `ParamChange` requires `P_k_cust` custodian cosignatures; §7.2, §7.5)."*):**
  > `Distinct-organisation compliance (D55) and stated-accuracy coverage by P_clock_skew (D58) cannot be enforced in code and rely on public audit of genesis and ParamChange documentation (and crates/rpl-tsa records but does not reject on per-token TSTInfo.accuracy, so a degrading authority counts toward f_tsa).`

---

### M3. Stale `*the orchestrator's reading*` markers in §7.5 and §7.6; §7.8 and §7.1 out of sync with format 1 in `crates/rpl-tlog`

**Locations:** `SPEC.md` §7.1 (line 172), §7.5 (line 201), §7.6 (line 206), §7.8 (line 227).

**Analysis:**
1. **Stale confirmed-reading markers:** D58 confirmed `P_seal_max < P_mmd` and the `P_beacon_lag` bound, and Appendix A was updated, but **§7.5 (line 201)** and **§7.6 (line 206)** still mark them `*the orchestrator's reading*`. (The exact replacement wording in **B2** updates both sites while distinguishing the confirmed witnessed-phase bounds from the proposed TSA-phase couplings.)
   *(Note: the other remaining `*the orchestrator's reading*` markers — `round_time(r) ≥ T_late + 1 s + P_clock_skew`, lower-middle median `t_{⌊(m−1)/2⌋}`, and the D57 window rule — were not confirmed in D58 and properly remain marked.)*
2. **§7.8 prematurely claims `crates/rpl-tlog/src/genesis.rs` already specifies format 2:** Line 227 says in present tense *"The byte layout is **format 2**, normatively specified in `crates/rpl-tlog/src/genesis.rs` (module documentation, with test vectors)."* In the repository today, `crates/rpl-tlog/src/genesis.rs` still implements **format 1** (`GENESIS_FORMAT = 1`, one pin per authority, `tests/vectors/genesis-v1.txt`). Compare §7.2's accurate phrasing for token records: *"specified normatively with its implementation in `crates/rpl-tlog`"*.
3. **§7.1 implementation-coverage note is stale:** Line 172 says *"the genesis entry and per-batch receipts are implemented (v0.3.0); median `T_ckpt` (and moving `receipt_status` onto it), RFC 3161 TSA verification, reserved composite witness cosignatures, post-genesis `ParamChange`, and the sequencer follow"*. In fact, `crates/rpl-tsa` v0.1.0 (RFC 3161 TSA token verification) is already merged on `main`, while `crates/rpl-tlog` v0.3.0 still implements the retired genesis format 1 (with genesis format 2, token records, and `rpl-tlog` TSA integration to follow).

**Exact replacement wording:**

- **§7.1 (line 172):**
  Replace:
  > `(tile reading, post-quantum composite and subtree/v1 verification, the genesis entry and per-batch receipts are implemented (v0.3.0); median T_ckpt (and moving receipt_status onto it), RFC 3161 TSA verification, reserved composite witness cosignatures, post-genesis ParamChange, and the sequencer follow)`
  with:
  > `(tile reading, post-quantum composite and subtree/v1 verification, per-batch receipts, and format-1 genesis are implemented in rpl-tlog v0.3.0, and standalone RFC 3161 token verification is implemented in crates/rpl-tsa v0.1.0; genesis format 2 (D56), median T_ckpt (and moving receipt_status onto it), logged TSA token records and rpl-tlog TSA integration (D57), reserved composite witness cosignatures, post-genesis ParamChange, and the sequencer follow)`

- **§7.8 (line 227):**
  Replace:
  > `The byte layout is **format 2**, normatively specified in crates/rpl-tlog/src/genesis.rs (module documentation, with test vectors). Format 1 (one pin per authority) was retired before any deployment and is rejected.`
  with:
  > `The byte layout is **format 2**, normatively specified with its implementation in crates/rpl-tlog/src/genesis.rs (module documentation, with test vectors; rpl-tlog v0.3.0 implemented format 1, which was retired before any deployment and is rejected once format 2 lands).`

---

## Minors

### m1. Stale header provenance paragraph

**Location:** `SPEC.md` Header (line 11).

**Problem:** Still reads `and v0.3.2 had a review and confirmation round (docs/reviews/spec-v0.3.2/). Appendices B–F map each round's changes.` It omits `v0.3.3`'s review and confirmation round (`docs/reviews/spec-v0.3.3/`) and the new Appendix G.

**Exact replacement wording (line 11):**
> `**Frozen by the CTO on 2026-12-05.** Changes from here on come through formal-model and implementation findings, as patch versions. v0.1 had a cross-model review (Neon, docs/reviews/gemini-spec-v0.1.md), v0.2 and v0.3 had confirmation rounds (docs/reviews/gemini-spec-v0.2-confirm.md, docs/reviews/gemini-spec-v0.3-confirm.md), and v0.3.2 and v0.3.3 had review and confirmation rounds (docs/reviews/spec-v0.3.2/, docs/reviews/spec-v0.3.3/). Appendices B–G map each round's changes. It comes from the design brainstorm in docs/brainstorm.html, which keeps the decision history and diagrams. Where the two disagree, this document wins.`

---

### m2. Incomplete Appendix G `Where` column (and minor §21 D58 citation)

**Locations:** `SPEC.md` Appendix G (lines 780–788), §21 (line 571).

**Problem:**
- Every row of Appendix G omits `§22` (unlike Appendices E and F).
- Row 2 (D56) omits `§7.2` (which added "by name").
- Row 4 (D58 `P_clock_skew`) omits `Header`.
- Row 5 (D58 confirmed readings) omits `§7.5`, `§7.6`, `§22`, and the two confirmed `crates/rpl-tsa` strict-DER tolerances.
- §21 line 571 says `confirmed by the CTO, 2026-12-10` without `, D58` (unlike §4.1 and Appendix A).
- *(Checked: §22 ordering is clean — `D1` through `D58` are in numerical order.)*

**Exact replacement wording:**

- **§21 (line 571):**
  Replace `confirmed by the CTO, 2026-12-10,` with `confirmed by the CTO, 2026-12-10, D58,`.

- **Appendix G (lines 780–788, reflecting the review fixes once applied):**
  ```markdown
  ## Appendix G: v0.3.4 changes (from building the timestamp-authority verifier)

  | Change | Where | Decision |
  |---|---|---|
  | `P_tsa_list` holds at most one authority per organisation (enforced at genesis and `ParamChange` audit) | Header, §6 (`A-tsa`), §7.2, §7.5, §7.8, §21, §22, Appendix A | D55 |
  | Authorities pinned by one to four certificate hashes, counted once by name; genesis format 2 (format 1 retired before deployment); `m ≤ 64`; compromised/retired pin residual and non-retroactive `ParamChange` stated | Header, §7.1, §7.2, §7.5, §7.8, §21, §22, Appendix A | D56 |
  | Only logged tokens count: first valid token per authority in the seal's window; window boundary, consistency, unattested-boundary handling, and TSA-phase `P_mmd` / `P_beacon_lag` couplings specified | Header, §4.1, §6 (`A-clock`), §7.1–§7.3, §7.5, §7.6, O23, §21, §22, Appendix A | D57 |
  | `P_clock_skew` covers the authorities' stated accuracy (checked at genesis and `ParamChange`; `rpl-tsa` records without rejecting) | Header, §6 (`A-tsa`), §7.2, §7.5, §7.8, §21, §22, Appendix A | D58 |
  | The orchestrator's readings on witnessed-phase `P_seal_max < P_mmd`, the `P_beacon_lag` bound, the same-seal `leaf_index` tie-break, and `crates/rpl-tsa`'s two strict-DER tolerances confirmed | §4.1, §7.5, §7.6, §21, §22, Appendix A | D58 |
  ```

---

### m3. Align `A-clock`, §7.1 ("Seals"), and O23 with D56/D57 logged-token mechanics

**Locations:** `SPEC.md` §6 (`A-clock`, line 144), §7.1 (line 167), §20 (O23, line 533).

**Problem:**
- `A-clock` says `T_ckpt` is within `P_clock_skew` (+ 1 s) of "true time"; in the TSA phase under D57, tokens are fetched after the seal is cut, so `T_ckpt` is within `P_clock_skew` (+ 1 s) of the honest authorities' **attestation time** (and strictly bounds existence time from above).
- §7.1 ("Seals") says the operator *"gets the checkpoint's attestations (§7.2) and publishes it to the checkpoint mirror (§7.3)"*, which describes only the witness phase; in the TSA phase, tokens are logged after the checkpoint and finalize at the next seal boundary (§7.2, D57).
- O23 says *"for a seal carrying `m ≥ k` distinct attestations (witness cosignatures with `k = P_k_wit`, or TSA tokens with `k = P_k_tsa`)"* without noting that TSA attestations are the valid logged token records in `S`'s D57 window, deduplicated by authority name (D56).

**Exact replacement wording:**

- **§6 (`A-clock`, line 144):**
  Replace:
  > `A seal's checkpoint time T_ckpt (§7.2) is within P_clock_skew (+ 1 s whole-second truncation) of true time`
  with:
  > `A seal's checkpoint time T_ckpt (§7.2) is within P_clock_skew (+ 1 s whole-second truncation) of true attestation time`

- **§7.1 (Seals, line 167):**
  Replace:
  > `Every P_seal (D13) the operator takes the latest batch checkpoint as a **seal**: it gets the checkpoint's attestations (§7.2) and publishes it to the checkpoint mirror (§7.3).`
  with:
  > `Every P_seal (D13) the operator takes the latest batch checkpoint as a **seal**: in the witnessed phase it collects witness cosignatures (§7.2) and publishes the attested seal to the checkpoint mirror (§7.3); in the timestamp-authority phase it logs the seal's TSA tokens and closes its window at the next seal boundary (§7.2, D57).`

- **§20 (O23, line 533):**
  Replace:
  > `for a seal carrying m ≥ k distinct attestations (witness cosignatures with k = P_k_wit, or TSA tokens with k = P_k_tsa)`
  with:
  > `for a seal with m ≥ k distinct attestations (witness cosignatures with k = P_k_wit, or first valid logged TSA token per authority name in the seal's D57 window with k = P_k_tsa, D56–D57)`

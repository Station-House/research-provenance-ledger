# Confirmation Round: Research Provenance Ledger (`SPEC.md` v0.2)

**Reviewer:** Gemini · **Target:** `SPEC.md` v0.2 (2026-12-05) · **Prior review:** `docs/reviews/gemini-spec-v0.1.md`

---

## Finding-by-Finding Confirmation

| Finding ID | Status | Note |
|---|---|---|
| **B1** | **partially** | D40 (published ciphertext, VSS, `SealCheck`) solves the core operator-veto and corrupted-share issues. However, `SealCheck` runs on an operator VM without requiring custodians or TLS-pinned `SealCheck` to verify the ciphertext is actually on an *independent* mirror (re-opening B1), contradicts O10's `Dispatch` requirement, and proves hash match rather than semantic validity for manual seals (`NB3`). |
| **B2** | **partially** | D41 (two-key solve/grade split, zero-egress Grade VM, honest Semi-private scoping / XP) fixes the API dashboard and in-VM answer-key leaks. However, the Solve→Grade handoff is neither encrypted nor mutually attested — leaking Private-tier candidate outputs to the operator and allowing tampering — and the grading bundle needs the pinned reference spec (`NB2`). |
| **B3** | **partially** | §4 splits witnesses/custodians and §7.4 fixes the non-equivocation bound (`f_wit < 2·P_k_wit − P_n_wit`). However, that bound is too loose for §7.2's new median timestamp `T_ckpt`, which breaks unless `2·f_wit < P_k_wit` (`NB1`). |
| **B4** | **partially** | `EvalImageApproval`, `EvalImageRevocation`, `report_data` binding, log-before-release, and `HoldoutCommit` inclusion checks resolve most of B4. Remaining gaps: O10 omits `EvalImage.role ↔ key_bundle` binding and conflicts with `SealCheck` (`NB3`), `EvalImageRevocation` is censorable via the sequencer and vulnerable to 1-custodian Byzantine DoS (`NM2`), and §16.4 step 4 omits witness-key verification of the inclusion checkpoint (`Nm3`). |
| **B5** | **partially** | Witness-quorum `T_ckpt` and `P_clock_skew`/`P_beacon_lag` solve operator timestamp forgery in principle, but median `T_ckpt` fails when `f_wit ≥ P_k_wit / 2` (`NB1`), and §7.6 contradicts §3 ("sees only hashes") by requiring witnesses to reject checkpoints containing past drand rounds (`NB4`). |
| **B6** | **partially** | D42's zero-discretion default (`P_hazard_default`) and external-member gate resolve the E6/D37 bootstrap deadlock. Minor cleanup: define a pre-registered default recipient set when conflicted, and note O18 is retroactively checked at reveal under E1's one-time keys (`Nm2`). |
| **B7** | **partially** | Custodian cosignatures, hard bounds, and non-retroactivity (O16) close the core `ParamChange` attack. However, §7.5's critical list omits `P_run_timeout`, `P_unaccounted_max`, `P_k_retract`, `P_clock_skew`, `P_beacon_lag`, `P_family_window`, `P_lineage_excl_depth`, `P_dispute_n`, `P_rep_timeout`, and `P_check_cpu/mem` (`NM5`). |
| **B8** | **partially** | Acknowledging the operator-run `IdentityProvider` and moving held-out security to global budgets (D44) is the right pivot, but O22 is mathematically unsatisfiable as stated (`M · P_qhold_floor > P_qhold_global` and empty fresh pool, `NB5`), §12.3 `Dispute` majority voting remains vulnerable to operator Sybils (`NM1`), and O7 is still stated per private identity rather than per key (`NM1`). |
| **M1** | **partially** | D43 (one-time keys, sealed lineage, committed recipients, salted commitments, out-of-band delivery) cleanly closes Day-0 leakage. However, sensitive-run mode (§11) lacks an `EvalImage` role, sealing/mirror-publish protocol, and formal obligation (`NM6`). |
| **M2** | **partially** | Live N, author-level visibility (`P_family_window`), O21 plan reveal, and beacon after irrevocable `DispatchRequest` fix the main vectors. Remaining holes: O1/O9b still count `Dispatch`es instead of `DispatchRequest.planned_n`, seed hash omits `dispatch_request_id`, O21 backstop anchors to `T_ckpt(dispatch)` (missing if never dispatched), and `SealCheck` isn't required to match `Declaration.plan_commit` (`NM4`). |
| **M3** | **resolved** | Aggregate-only outputs, quantized timing/tokens, forbidden telemetry, and `safetensors`/no-`trust_remote_code`/pinned inference close the Grade-output and open-weights RCE channels (the new Solve→Grade handoff leak is tracked as `NB2`). |
| **M4** | **partially** | Logging exposure at `CustodianRelease` closes the kill-VM-after-call race. However, O12 still fails on same-checkpoint releases and overlapping concurrent runs, and O11/O12/O19 don't specify whether 1 or `P_k_cust` releases trigger exposure (`NM3`). |
| **M5** | **resolved** | `P_k_grade` and `CustodianVerdict` removed; replaced with post-reveal G4a re-checking and optional `P_grade_vendors` multi-vendor attested graders. |
| **M6** | **partially** | §5 G4a sampling probability, v1 scope (Lean + pinned TLC), §12.3 timeouts/disputes, and §12.4 SMT rules resolve the original issues; however, §12.3's dispute majority vote is newly vulnerable to operator Sybils under D44 (`NM1`). |
| **M7** | **resolved** | O8 is now non-vacuous (disjoint receipts, `0 ≤ attributed ≤ total`, `P_unaccounted_max` flag), `A-billing` requires authenticated billing, and unaudited accounts are stated in §13/§21 (`P_unaccounted_max` governance noted in `NM5`). |
| **M8** | **resolved** | §7.3 and `A-mirror` place mirrors under witnesses/independent parties with zero operator admin rights. |
| **M9** | **resolved** | Edge direction fixed (`child → parent`), `Code` and `Trajectory` added, new edges + separate taint/contamination columns added, extension edges & param immutability enforced, O6 scoped to active holdouts across digests, and `mutated_from` sealed in the problem bundle (small path note in `Nm3`). |
| **M10** | **resolved** | Trace/lasso/multi-trace vacuity witnesses, `Init`-trace + action-coverage + non-deadlock checks, pinned `policy.toml`/bounds/inductive invariants, clean `lean4checker` + definitional equality + axiom whitelist/bans, resource caps, and F10–F14 thoroughly resolve M10 (one minor wording carryover in §18.3 noted in `Nm3`). |
| **M11** | **partially** | O9a/O9b split, O5 upgraded to Lean with `link` closure, O14 generalized to `(k1, n1) → (k2, n2)`, O16–O22 added, and §20.1 vacuity witnesses included. New obligations O10, O12, O16, O18, O22 need the fixes in `NB3`, `NB5`, `NM3`, `NM5`, `Nm2`, and witness median-time accuracy (`NB1`) needs an obligation. |
| **M12** | **resolved** | §4.1 XF and §5.1 explicitly state the pre-receipt front-running residual and mitigations. |
| **M13** | **resolved** | §11 states `RecordedResponse` authenticity limits/mitigations and forbids telemetry on held-out and sensitive runs. |
| **M14** | **partially** | §14 defines `author`, `replicated_failure`, and `governance` (`P_k_retract`), adds `Reinstate`, and ensures retraction never cancels reveal. However, during bootstrap (D37), 2 founders on the safety panel can form a `governance` quorum alone if `P_k_retract ≤ 2` (`Nm1`), and `replicated_failure` relies on §12.3's Sybil-vulnerable dispute vote (`NM1`). |
| **m1** | **partially** | Almost all parameters reconciled and missing ones added; `P_release_sla` is still listed in Appendix A and unused anywhere in the body (`Nm3`). |
| **m2** | **resolved** | Added `A-witness`, `A-clock`, `A-eval-image`, `A-custody-liveness`, `A-storage`, `A-sealer-rand`, tightened `A-id`/`A-billing`/`A-provider`/`A-tee`/`A-checker`, and expanded `Used by`. |
| **m3** | **resolved** | All prior *orchestrator's reading* proposals (`D11–D14`, `D22–D24`, `D39`) confirmed as CTO rulings in §22. |
| **m4** | **partially** | §8.1/§9 mapping to `Artifact` clarified and `CustodianVerdict` removed; `CustodianReveal` is still unreferenced in the body and `DisclosureDecision` is only obliquely referenced in §15 E7 (`Nm3`). |
| **m5** | **resolved** | §5 G2 accurately scopes RPL's guarantee to G1/G6 integrity of opaque `Decision` hashes. |
| **m6** | **resolved** | §16.9 and §21 state that public-vs-hidden score gaps are heuristic audit signals and can be evaded by throttling. |
| **m7** | **resolved** | §1 and §7.1 explicitly establish off-log content-addressed storage with on-log digests/metadata. |
| **N1** | **resolved** | D15 added to §22 and Q1/Q2/Q5 tombstones added in §21 (`D6` still uncited in body, `Nm3`). |
| **N2** | **resolved** | §5 adds the universal assumptions footnote (`A-hash, A-sig, A-clock`) and cleans up redundant cells. |
| **N3** | **resolved** | §15 explicitly states that E1–E7 apply to every §8.1 kind. |
| **N4** | **resolved** | §6 (`A-tee`) and §16.4 step 2 specify joint CPU-TEE and GPU-CC attestation. |
| **N5** | **resolved** | O11 now states a concrete predicate. |
| **N6** | **resolved** | §18.2 notes copyleft licence inheritance upon reveal. |

---

## New Findings

### New Blockers

#### NB1 — Witness-quorum median time `T_ckpt` (§7.2) breaks under the stated witness collusion bound `f_wit < 2·P_k_wit − P_n_wit` (§4, §7.4)

- **Sections:** §4 (line 68), §6 (`A-witness`, `A-clock`), §7.2 (line 163), §7.4 (line 172).
- **Problem:** §7.4 states that 4-of-5 witnesses tolerate up to `f_wit = 2` colluding witnesses for safety (`f_wit < 2·P_k_wit − P_n_wit = 3`). Yet §7.2 defines `T_ckpt` as the **median** of the `P_k_wit` witness cosignature timestamps. For a median of `k` values to be guaranteed to lie between honest witnesses' timestamps (and hence within `P_clock_skew` of true time), strictly more than half of the `k` signers must be honest: **`2·f_wit < P_k_wit`**. With `P_k_wit = 4` and `f_wit = 2`, Byzantine witnesses are half of the quorum and can drag the median arbitrarily far into the future or past.
- **Scenario:** With 4-of-5 witnesses and 2 colluding witnesses (`W1, W2`), the operator obtains 2 honest cosignatures (`2026-12-05`) and 2 Byzantine cosignatures (`2099-01-01`). The 4 sorted timestamps are `[2026, 2026, 2099, 2099]`, whose median is `2062` (postdating by 36 years, breaking E2/O15) — or with `1970-01-01`, `1998` (backdating by 28 years, breaking G1/G6/O3).
- **Proposed fix:** Tighten the witness safety bound in §4, §6 (`A-witness`), and §7.4 to **`f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`** (for 4-of-5, `f_wit ≤ 1`, which matches the liveness bound `P_n_wit − P_k_wit = 1`!). Add a formal obligation in §20 proving that `T_ckpt` lies within `[min_honest, max_honest]` whenever `2·f_wit < P_k_wit`.

---

#### NB2 — Unencrypted, unauthenticated Solve-VM → Grade-VM handoff (§16.4 step 5) breaks Private-tier secrecy and permits output tampering

- **Sections:** §5.1, §16.2, §16.4 (steps 4–5), §16.5 (Private tier), §16.8 (XL).
- **Problem:** §16.4 step 5 states *"The candidate output goes to a separate grade VM with no network egress,"* without requiring encryption or mutual attestation between the Solve VM and Grade VM. A candidate output (e.g., a Lean/TLA+ proof of a held-out spec, or a malicious contributor harness emitting the problem prompt verbatim as its "candidate output") reveals the problem bundle. Passing it through operator-controlled storage/network in plaintext breaks Private-tier operator secrecy (§16.5) and lets the operator tamper with or swap candidate outputs before grading. Additionally, §16.2 puts the reference spec only in the problem bundle, whereas the Grade VM needs the pinned reference spec / theorem statement inside the grading bundle to verify definitional equality (F4).
- **Scenario:** On a Private-tier FVBench run, a contributor (or operator-submitted harness) outputs the decrypted problem statement as its "proof." The Solve VM passes it in plaintext via the operator's orchestrator to the Grade VM, leaking the Private-tier problem directly to the operator. Alternatively, the operator corrupts a rival's valid proof in transit between the Solve VM and Grade VM.
- **Proposed fix:**
  1. Require a **mutually attested encrypted handoff**: the Grade VM exposes an attested ephemeral key `pk_grade` bound to `dispatch_ref`, and the Solve VM encrypts `(candidate_output, solve_transcript, quantized_solve_metrics)` to `pk_grade` and signs it with `sk_solve`. The Grade VM verifies the Solve VM's attestation and signature bound to `dispatch_ref` before grading; no plaintext candidate output leaves the Solve VM.
  2. Include the pinned reference spec files/hashes needed for grading inside the **grading bundle** (§16.2).

---

#### NB3 — `SealCheck` does not verify independent mirror availability (re-opening B1), contradicts O10, and O10 omits `EvalImage.role ↔ key_bundle` binding

- **Sections:** §3, §15 (`SealCheck`), §16.2, §16.3, §16.4 (step 3), §20 (O10).
- **Problem:** Three protocol bugs introduced by `SealCheck` and the updated O10:
  1. *Re-opened B1 (operator ciphertext withholding):* Custodians store no ciphertext (§3), and `SealCheck` runs on an operator-booted VM. Nothing requires custodians or TLS-pinned `SealCheck` to fetch and verify the ciphertext directly from an *independent* mirror (`A-storage`) rather than from operator-supplied host storage.
  2. *O10 vs. `SealCheck` contradiction:* O10 mandates that *"a key share is released only... for a witnessed dispatch within budget,"* yet `SealCheck` runs *before* `HoldoutCommit` or `DisclosureSeal` is accepted (no `Dispatch` exists).
  3. *Missing role-to-bundle binding in O10:* O10 checks only *"an unrevoked approved measurement,"* not that `role: solve` receives only the **problem-key** share, `role: grade` receives only the **grading-key** share, and `role: sealcheck` runs with no untrusted code and no arbitrary egress.
- **Scenario:**
  1. The operator passes an E5 `DisclosureSeal` ciphertext from local disk into `SealCheck`; `SealCheck` succeeds while zero independent mirrors hold the ciphertext. At `P_hazard_cap`, the operator deletes its local copy and suppresses the finding forever.
  2. An adversarial operator boots an approved **solve** image (with API egress) and requests **grading-key** shares; every condition of O10 as written passes, leaking the answer key.
- **Proposed fix:**
  1. Require custodians' automated services (or `SealCheck` via TLS-pinned HTTPS fetch from `≥ 1` allowlisted independent mirror, with zero other egress) to verify `H(fetched_mirror_bytes) == ciphertext_digest` directly against `A-storage` *before* accepting `DisclosureSeal` or `HoldoutCommit`. Also soften line 305's claim for manual `DisclosureSeal`s (hash check proves faithful reveal of committed bytes, not semantic validity of manual payloads; semantic validity holds for schema-checked `HoldoutCommit`s and enclave-produced seals).
  2. Partition O10 explicitly by `EvalImage.role`: `solve` → problem-key only + witnessed `Dispatch` within budget; `grade` → grading-key only + witnessed `Dispatch` + zero egress + valid Solve-VM attestation; `sealcheck` → unaccepted `HoldoutCommit`/`DisclosureSeal` only + verified independent-mirror ciphertext + zero non-mirror egress.

---

#### NB4 — §7.6 contradicts §3 and C2SP `tlog-witness` ("sees only hashes") by requiring witnesses to validate drand rounds inside records

- **Sections:** §3 (line 53), §7.4, §7.6 (line 186).
- **Problem:** §3 defines witnesses as C2SP `tlog-witness` services that *"see only hashes."* Yet §7.6 line 186 states: *"Witnesses refuse to cosign a checkpoint containing a record whose named round was already public at that checkpoint's time (O3)."* A hash-only witness cannot inspect leaf payloads to read named drand rounds.
- **Scenario:** A Quint model or implementation cannot satisfy both §3 (hash-only C2SP witness) and §7.6 (record-level drand validation by witnesses).
- **Proposed fix:** Delete the witness-refusal sentence from §7.6. Because checkpoints carry witness-quorum time `T_ckpt` (§7.2), **verifiers, replayers, and custodians** simply reject as invalid any record whose named round `r` violates `T_ckpt(record) + P_clock_skew < round_time(r) ≤ T_ckpt(record) + P_beacon_lag`. Witnesses remain strictly hash-only.

---

#### NB5 — O22 (Global held-out budget + `P_qhold_floor` + "never a refusal") is mathematically unsatisfiable under unbounded identities or an empty replacement pool

- **Sections:** §16.4 (steps 1, 3), §16.7 (line 354), §20 (O22), §22 (D44).
- **Problem:** O22 requires simultaneously: (a) graded queries per item set `≤ P_qhold_global` per period across all identities, (b) reaching `P_qhold_global` triggers rotation and is *"never a refusal"*, and (c) *"every identity keeps at least `P_qhold_floor`."* This is unsatisfiable in two regimes:
  1. *Pigeonhole impossibility:* Whenever active identities `M` (legitimate or operator-minted under D44) satisfy `M · P_qhold_floor > P_qhold_global`, it is mathematically impossible to give every identity `P_qhold_floor` queries on an item set without breaching `P_qhold_global`.
  2. *Depleted replacement pool:* Expert-verified held-out items (§18.3) are finite. Once `P_qhold_global` rotations exhaust the fresh item pool, you cannot satisfy both `queries ≤ P_qhold_global` and *"never a refusal."*
  3. *Textual contradiction with §16.4:* §16.4 steps 1 and 3 require a `Dispatch` to *"fit within `P_qhold` and `P_qhold_global`"* (refusing over-budget dispatches), contradicting §16.7/O22's *"never a refusal."*
- **Scenario:** In Quint, with `P_qhold_global = 10`, `P_qhold_floor = 3`, and 4 identities (`4 × 3 = 12 > 10`), O22 has no valid execution trace. Operationally, an adversarial operator using minted identities can force rapid rotations until the fresh held-out pool empties, forcing either a refusal or a leakage-bound breach.
- **Proposed fix:**
  1. Split O22 into an **unconditional security invariant** (`graded queries per item set ≤ P_qhold_global`; custodians refuse further releases on a retired set and trigger rotation/reveal) and a **conditional UX/liveness property** (*"whenever the fresh held-out pool is non-empty, reaching `P_qhold_global` rotates to a fresh set without blocking contributors"* — explicitly stating fallback behavior if the fresh pool runs dry, e.g., queueing until replenishment).
  2. Replace the unconditional `P_qhold_floor` guarantee in O22 with a **per-identity share cap** (`P_qhold` per item set before rotation, ensuring no single heavy user crowds out others while `M ≤ P_qhold_global / P_qhold_floor`), and align §16.4 steps 1 & 3 to distinguish per-set rotation (`P_qhold_global`) from per-identity fairness pacing (`P_qhold`).

---

### New Major Findings

#### NM1 — Operator-run `IdentityProvider` (D44) still breaks §12.3 `Dispute` majority voting and leaves O7 publicly unverifiable

- **Sections:** §4, §12.2–§12.3, §17, §20 (O5, O7).
- **Problem:** D44 switched held-out budgets to global bounds because the operator can mint identities, but two remaining mechanisms still rely on non-Sybilness against the operator:
  1. *§12.3 `Dispute` majority:* A `fails_to_replicate` opens a `Dispute` decided by a majority of `P_dispute_n` beacon-drawn replayers, whose verdict triggers `replicated_failure` retraction (§14). An adversarial operator can flood the replayer pool with minted Sybil keys outside the lineage and capture the majority in every dispute.
  2. *O7 (`Per-identity held-out queries ≤ P_qhold`):* Because `identity_ref` is private (§17), O7 cannot be verified on the public ledger across keys/scopes — only per pseudonymous key.
- **Scenario:** An honest replayer flags a fabricated CPU eval (`fails_to_replicate`). The operator floods the replayer pool with 500 Sybils, wins the `P_dispute_n` majority, and suppresses the retraction — or conversely uses a Sybil majority to falsely retract a competitor's valid result.
- **Proposed fix:** For **G4a** disputes, draw dispute adjudicators from the **independent institution/partner pool** (witnesses/custodians/external partners, not operator-minted identities), and for formal proof checks treat any valid self-certifying proof or counterexample trace as decisive over majority voting. Scope O7 in §20 explicitly to *"per pseudonymous key (closed over `link`)"*.

---

#### NM2 — `EvalImageRevocation` (§16.3) is censorable by the operator and vulnerable to single-Byzantine-custodian DoS

- **Sections:** §4, §15 (`SealCheck`), §16.3 (line 325).
- **Problem:** (1) If `EvalImageRevocation` propagates only via the operator's ledger, the operator can censor it pre-receipt (§5.1) so the other `P_k_cust` custodians keep releasing shares to a compromised image. (2) Under §4, up to `P_k_cust − 1` custodians may be Byzantine; allowing *any single* custodian to permanently revoke every `solve`, `grade`, and `sealcheck` image lets 1 Byzantine custodian halt all held-out evaluations and all E1/E2 `DisclosureSeal` acceptances indefinitely.
- **Scenario:** One compromised custodian continuously revokes the active `sealcheck` image, blocking all new `DisclosureSeal`s and `HoldoutCommit`s. Conversely, an honest custodian submits a legitimate revocation to the sequencer, which drops it while draining shares from the remaining 4 custodians.
- **Proposed fix:** Distribute `EvalImageRevocation` directly via **custodian-to-custodian gossip and witness mirrors** (bypassing the sequencer). Treat single-custodian revocation as an **immediate quarantine** that a `P_k_cust` custodian supermajority can override while ejecting/rotating a malicious custodian.

---

#### NM3 — O12 ("clean for P") fails under same-checkpoint releases and overlapping concurrent runs, and O11/O12/O19 lack a release-quorum rule

- **Sections:** §16.4 (step 3), §16.6 (line 346), §20 (O11, O12, O19).
- **Problem:** O12 defines `clean(R, P)` as *"no other release naming P for that item has an earlier checkpoint time."*
  1. Two runs R1 and R2 targeting `(item X, Provider P)` whose `CustodianRelease` records land in the **same checkpoint** (same `T_ckpt`) are *both* marked clean, even though one runs after the other exposes X to P.
  2. If R1 releases at `10:00` (runs slowly, queries P at `10:15`) and R2 releases at `10:01` (runs fast, queries P at `10:02`), O12 marks R1 clean even though R2 exposed X to P before R1 queried P.
  3. O11, O12, and O19 do not specify whether exposure is counted at `≥ 1` custodian release (aborted-run DoS risk against `P_exposure_max`) or `≥ P_k_cust` releases (actual decryption).
- **Scenario:** R1 and R2 release in the same `P_seal` window; R1 sends item X to Provider P, R2 sends it 2 minutes later, and O12 certifies both "clean for P."
- **Proposed fix:** Strengthen O12 to: *Run R is clean for P ⇔ no other run `R' ≠ R` naming P for that item has a release checkpoint time `≤ T_ckpt(outcome(R))`* (or serialize runs per `(item, P)`). Pin the exposure threshold consistently across O11, O12, and O19 (e.g., `≥ 1` release for conservative O12 cleanliness; `≥ P_k_cust` releases for O19 `P_exposure_max` retirement).

---

#### NM4 — `DispatchRequest` (M2 fix) leaves four loopholes in O1, O9b, O21, and seed derivation

- **Sections:** §10 (lines 248–250), §20 (O1, O9b, O21).
- **Problem:**
  1. *Un-dispatched slots evade O1/O9b:* A `DispatchRequest` commits `planned_n`, yet O1 and O9b still count only `Dispatch` records. A contributor can request `planned_n = 20`, inspect all 20 seeds after the beacon, launch only 1 `Dispatch` for the luckiest seed, and display `N = 1`.
  2. *Seed collision:* `H(beacon || decl_id || dispatch_index)` collides if two `DispatchRequest`s under the same `decl_id` name the same future beacon round.
  3. *Missing `T_ckpt(dispatch)` in O21:* §10 anchors the dispatched-plan reveal backstop to `T_ckpt(dispatch) + P_run_timeout[class]`. If a `DispatchRequest` never produces a `Dispatch`, `T_ckpt(dispatch)` never exists and the plan never auto-reveals.
  4. *Missing `plan_commit` check:* When the plan is custody-sealed at `DispatchRequest` time, nothing requires `SealCheck` to verify `H(plan || metadata || salt) == Declaration.plan_commit`, allowing post-hoc plan substitution.
- **Scenario:** A contributor commits `Declaration D`, files `DispatchRequest(planned_n = 20)` against a public benchmark, tests the 20 beacon seeds locally, dispatches only index 13, and publishes a `Result` with `N = 1`.
- **Proposed fix:** Define `N` in O1 as `max(∑ planned_n across DispatchRequests, count of Dispatches)`; make O9b flag un-dispatched `DispatchRequest` slots past `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]`; anchor O21 to that same deadline; include `dispatch_request_id` in the seed hash (`H(beacon || dispatch_request_id || dispatch_index)`); and require `SealCheck` to verify `Declaration.plan_commit`.

---

#### NM5 — §7.5's critical `ParamChange` list omits integrity- and liveness-critical parameters

- **Sections:** §7.5 (line 177), §20 (O16).
- **Problem:** §7.5 permits the operator alone to change any parameter not listed as critical. The list omits `P_run_timeout[class]` (O9b, O21), `P_unaccounted_max` (G5/O8), `P_k_retract` (§14/O20), `P_clock_skew` and `P_beacon_lag` (O3), `P_family_window` (§10), `P_lineage_excl_depth` (O5), `P_dispute_n` and `P_rep_timeout` (§12.3), and `P_check_cpu` / `P_check_mem` (§18.4). Also, O16 checks `≥ P_param_delay_min` rather than `≥ P_param_delay` (with `P_param_delay ≥ P_param_delay_min`), and `P_hazard_default ≤ P_hazard_cap ≤ P_hazard_cap_max` is not stated as a hard bound.
- **Scenario:** The operator unilaterally changes `P_run_timeout = 100 years` (nullifying O9b and O21), `P_unaccounted_max = 1.0` (nullifying G5/O8), or `P_lineage_excl_depth = 0` (nullifying O5) as "operational parameters."
- **Proposed fix:** Invert §7.5's rule: require `P_k_cust` custodian cosignatures for **all** Appendix A parameters except an explicit narrow operational allowlist (`P_seal`, `P_cert`, `P_budget`), fix O16 to enforce `≥ P_param_delay` seals, and add `P_hazard_default ≤ P_hazard_cap ≤ P_hazard_cap_max` and `P_rep[proof] = 1` as hard bounds.

---

#### NM6 — Sensitive-run mode (D43) lacks an `EvalImage` role, sealing/publish workflow, and formal obligation

- **Sections:** §11 (line 259), §16.3 (line 323), §20.
- **Problem:** §11 introduces sensitive-run mode (D43) inside an attested environment whose outputs are sealed under §15 on completion without passing through the operator in clear. However, `EvalImage.role` (§16.3) only includes `solve | grade | sealcheck`, and neither §15, §16, nor §20 specifies how a sensitive-run enclave generates a one-time key, seals outputs to custodians, or publishes the ciphertext to `A-storage` without operator interception.
- **Scenario:** A researcher attempts to run a 0-day fuzzing experiment in sensitive-run mode, but there is no approved image role or direct-to-mirror publication protocol to prevent the operator from reading or dropping the output on completion.
- **Proposed fix:** Either add `role: sensitive` to `EvalImage` with an explicit attested auto-sealing and TLS-pinned mirror-publish workflow (covered by O10/O15), or explicitly defer sensitive-run mode to post-v1 so v0.2 does not freeze an unspecified mechanism.

---

### New Minor Findings

#### Nm1 — `P_k_retract` (§14) allows operator founders to form a `governance` retraction quorum alone during bootstrap

- **Sections:** §14 (lines 283–284), §15 (D37).
- **Problem:** §14 defines the `governance` set as *"the safety panel plus custodians"* while stating *"The operator alone is never an authority over others' work."* During bootstrap (D37), the safety panel holds 2 operator founders (CTO + CEO); if `P_k_retract ≤ 2`, the founders alone satisfy `governance`.
- **Scenario:** With 2 founders on the safety panel, 1 external custodian, and `P_k_retract = 2`, the founders retract a rival's artifact with zero custodian signatures.
- **Proposed fix:** Require `governance` retractions to carry at least `P_k_cust` (or a majority of) external custodian signatures, never satisfiable by operator/founder seats alone.

---

#### Nm2 — E6's conflicted-panel default lacks a pre-registered recipient list, and O18 is retroactive under E1 one-time keys

- **Sections:** §15 (E1, E6, D42, D43), §20 (O18).
- **Problem:** (1) When the safety panel is conflicted, E6 says *"recipients are notified immediately,"* without specifying who picks those recipients. (2) Under E1's one-time keys (D43), author identity is hidden until reveal, so O18 (*"a conflicted panel can't record a staging decision"*) cannot be enforced preventively on the public log before reveal — only detected attributably at reveal.
- **Scenario:** A founder posts a hazard finding under a one-time key; before reveal the public log cannot block a conflicted staging record, and if the panel recuses itself there is no predefined recipient list.
- **Proposed fix:** Define a pre-published **default vetted recipient registry** used automatically under E6's zero-discretion default, and clarify in O18 that conflicts are barred preventively when known and **attributably detected at reveal** when one-time keys open.

---

#### Nm3 — Residual spec hygiene and minor precision drifts

- **Sections:** §8.2 (line 220), §9 (lines 240–241), §10 (line 248), §16.4 (steps 4–5), §18.3 (line 411), §21 (line 520), §22 (D6), Appendix A (line 604).
- **Problem:**
  1. `P_release_sla` (Appendix A line 604) is still never referenced in the body text (if kept, cite it in §16.4 step 3 and note `P_release_sla > P_seal + P_mmd`).
  2. §16.4 step 5 (line 332) accidentally leaves the v0.1 review ID `(M3)` inline in the spec text.
  3. §9 lists `CustodianReveal` (unreferenced in §15–§16) and `DisclosureDecision` (called only "Decision records" in §15 E7); §22's `D6` is still never cited in the body.
  4. §18.3 line 411 still says *"Verification proves `Reachable ⊆ Valid`"* despite line 406 generalizing properties to temporal lasso and multi-trace relational properties.
  5. §21 line 520 writes *"below 2 custodians"* (`P_n_cust < 2`), whereas §16.2 line 319 writes `P_k_cust < 2` (which includes 1-of-2 / 1-of-3).
  6. §10 line 248 does not specify whether dispatched-plan custody ciphertexts are always published to independent storage (like `DisclosureSeal`s) during `P_k_cust < 2` bootstrap.
  7. §8.2 line 220 (`evaluated_on` contamination *"into trajectories"*) should note explicitly that contamination propagates across `trajectory —produced_by→ run —evaluated_on→ holdout` when a `Run` node mediates between `Trajectory` and `Holdout`.
  8. §16.4 step 4 (*"verifies the `HoldoutCommit` by inclusion proof"*) should specify that the enclave verifies the checkpoint's `P_k_wit` witness cosignatures against pinned witness keys rather than trusting a host-supplied root.
- **Proposed fix:** Apply these 8 localized edits in the v0.2 → v0.3 pass.

---

## Verdict

`SPEC.md` v0.2 is a huge leap forward — the core architectural pivots (D40–D44, witness-quorum time, two-key solve/grade split, global rotation budgets, ontology overhaul, FVBench grading rules, and O16–O22 + §20.1 vacuity witnesses) are fundamentally sound and resolve roughly half of v0.1's findings completely — **but v0.2 is not quite ready to freeze for the Quint models.** Freezing now would force the Quint specs to formalize five direct mathematical or protocol blockers (`NB1` broken witness median-time bound, `NB2` plaintext Solve→Grade handoff, `NB3` `SealCheck` mirror-availability gap and O10 role/dispatch contradictions, `NB4` hash-only witness vs. §7.6 drand check, and `NB5` mathematically unsatisfiable O22) alongside five sharp Major protocol loopholes (`NM1` Sybil-vulnerable `Dispute` majority & O7 scoping, `NM2` censorable/DoS-able image revocations, `NM3` O12 concurrent-release race, `NM4` `DispatchRequest` `planned_n`/seed/O21 holes, and `NM5` incomplete critical `ParamChange` list, plus scoping or deferring `NM6` sensitive-run mode). None of these require another architectural redesign; one tight v0.3 cleanup pass addressing `NB1`–`NB5` and `NM1`–`NM6` (plus `Nm1`–`Nm3`) will make the spec cleanly freeze-ready for Quint.

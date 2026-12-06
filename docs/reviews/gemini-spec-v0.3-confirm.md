# Confirmation Round 2: Research Provenance Ledger (`SPEC.md` v0.3)

**Reviewer:** Gemini · **Target:** `SPEC.md` v0.3 (2026-12-05) · **Prior round:** `docs/reviews/gemini-spec-v0.2-confirm.md`

---

## Finding-by-Finding Confirmation

| Finding ID | Status | Note |
|---|---|---|
| **NB1** | **resolved** | Witness bound tightened to `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)` across §4, §6, and §7.4, and O23 formalizes median-time accuracy in Lean. The math holds for all `m ≥ P_k_wit` cosignatures. |
| **NB2** | **partially** | §16.2 now includes the pinned reference spec/hashes in the grading bundle, and §16.4 step 5 / O24 authenticate Solve→Grade for integrity. However, neither §16.4 step 5 nor O24 requires the **Solve VM** to verify the Grade VM's approved, unquarantined `role: grade` attestation before encrypting to `pk_grade` — leaving Private-tier secrecy broken against an operator supplying its own public key (`NNB1`). |
| **NB3** | **resolved** | `SealCheck` fetches ciphertext directly from an allowlisted independent mirror over pinned TLS with zero other egress, custodians verify availability independently, semantic-validity scope is accurately stated (§15), and O10 cleanly partitions releases by `EvalImage.role`. |
| **NB4** | **resolved** | §7.6 keeps witnesses strictly hash-only and moves drand round-bound rejection to verifiers, replayers, and custodians' services. |
| **NB5** | **partially** | Splitting O22a/O22b, replacing `P_qhold_floor` with per-key pacing (O7), and falling back to the revealed retired set labelled `post-budget` (the orchestrator's reading of D44) cleanly resolves the unsatisfiability and honors the CTO's no-lockout condition. However, O22a counts published `results` *per period* rather than cumulative `CustodianRelease`-backed grading runs over an item set's lifetime (breaking the adaptive-leakage bound) and collides with O12's `"clean"` terminology (`NNB2`). |
| **NM1** | **resolved** | §12.3 decides self-certifying work by proof/trace without voting, draws non-self-certifying dispute adjudicators exclusively from the independent partner pool, and scopes O7 per key (closed over `link`). |
| **NM2** | **resolved** | §16.3 and O25 gossip/mirror `EvalImageRevocation` off-sequencer and treat single-custodian revocation as an immediate quarantine with `P_k_cust` override and custodian rotation for abuse. |
| **NM3** | **resolved** | §16.6, O12, and O19 cleanly define conservative first-release exposure, `P_k_cust`-release retirement, and `≤ outcome(R)` concurrency exclusion (one small clock-monotonicity refinement for Lean in `NNm1`). |
| **NM4** | **resolved** | §10, O1, O9b, and O21 now count `max(Σ planned_n, dispatches)`, bind `dispatch_request_id` into seeds, anchor overdue/reveal deadlines to `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]`, and require `SealCheck` to verify `Declaration.plan_commit`. |
| **NM5** | **resolved** | §7.5 cleanly inverts the rule so all Appendix A parameters require `P_k_cust` custodian cosignatures except `{P_seal, P_cert, P_budget}`, adds the missing hard bounds, and O16 enforces `≥ P_param_delay` (one gap on unbounded `P_seal`/`P_cert` in the operational allowlist noted in `NNM1`). |
| **NM6** | **resolved** | §11, §16.3, and O10 specify `role: sensitive` with enclave-side key generation, VSS splitting, direct pinned-TLS mirror publication, and zero held-out shares. |
| **Nm1** | **resolved** | §14 requires `governance` retractions to include `≥ P_k_cust` custodians so operator/founder seats can never satisfy it alone. |
| **Nm2** | **partially** | §9 and §15 E6 add the pre-published default `RecipientRegistry` and accurately note retroactive detection at reveal under one-time keys; however, O18 in §20 still states only the preventive check, which cannot be proved in Quint for one-time-key seals (`NNm1`). |
| **Nm3** | **resolved** | All 8 hygiene items (`P_release_sla`, inline `(M3)` removal, `CustodianReveal`/`DisclosureDecision`, `D6`, §18.3 trace wording, `P_k_cust < 2`, always-published plan ciphertexts, `trajectory → run → holdout` path, and pinned witness keys in §16.4 step 4) are fixed. |

---

## New Findings

Only findings that break a stated guarantee or would cause the Quint/Lean models to be wrong or unsound are reported below.

### New Blockers

#### NNB1 — Solve→Grade handoff (§16.4 step 5, O24) is one-sided: Solve VM never verifies Grade VM's attestation, breaking Private-tier secrecy

- **Sections:** §16.4 (step 5, line 332), §16.5 (Private tier), §20 (O24, line 497).
- **Problem:** O24 and §16.4 step 5 check only the Grade side (*"a grade VM grades only an output encrypted to its attested key and signed by a solve attestation for the same dispatch"*), ensuring integrity. Neither requires the **Solve VM** to verify that `pk_grade` belongs to an **unquarantined, custodian-approved `role: grade` `EvalImage` attestation** bound to `dispatch_ref` before encrypting its candidate output to `pk_grade`.
- **Scenario:** On a Private-tier held-out run, an adversarial operator boots the legitimate Solve VM, then supplies its own unattested public key `pk_op` (or a revoked/rogue VM's key) in place of `pk_grade`. The Solve VM encrypts its candidate output (which reveals the Private-tier problem statement/solution) to `pk_op`, and the operator decrypts it in the clear — completely bypassing NB2's fix and breaking §16.5's Private-tier secrecy guarantee.
- **Proposed fix:** Make §16.4 step 5 and O24 **mutually attested**: the Solve VM MUST verify the Grade VM's hardware attestation quote against an unquarantined, custodian-approved `role: grade` `EvalImage` measurement bound to `dispatch_ref` before encrypting `(candidate_output, quantized_metrics)` to `pk_grade`, and the Grade VM verifies the Solve VM's attestation and signature bound to `dispatch_ref`.

---

#### NNB2 — O22a counts published `results` *per period* rather than cumulative lifetime `CustodianRelease`-backed grading runs, breaking the adaptive-leakage bound

- **Sections:** §16.7 (lines 354–355), §20 (O22a, line 494), Appendix A (`P_qhold_global`, line 606).
- **Problem:** The *orchestrator's reading* fallback (running post-exhaustion submissions on the revealed retired set with a `post-budget` label) is sound and satisfies D44's no-lockout condition cleanly. However, O22a as written (`results labelled clean on an item set number ≤ P_qhold_global per period`) has two soundness bugs:
  1. **Counting `results` instead of `CustodianRelease`-backed grading runs:** An adversarial operator (or colluding contributor) can execute 500 graded queries (obtaining 500 Grade VM scores), withhold `Outcome`/`Result` records for 499 of them, and publish only 1 `Result` labelled clean — satisfying O22a (`1 ≤ P_qhold_global`) while adaptively overfitting 500×.
  2. **Resetting `per period` on the same unretired item set:** Adaptive leakage accumulates over an item set's *entire active lifetime*, not per period. Querying an unretired item set `P_qhold_global − 1` times in each of `k` consecutive periods extracts `k · (P_qhold_global − 1)` adaptive queries from the exact same secret set without ever triggering rotation, while labelling every result clean under O22a.
  *(Additionally, O22a overloads the label `"clean"`, which already means *"no earlier exposure to provider P"* in O12 — a Quint/Lean namespace collision between two independent predicates.)*
- **Scenario:** With `P_qhold_global = 100` per week and `P_reveal = 6 months`, an adversary runs 99 graded queries every week for 20 weeks (1,980 adaptive queries on the same held-out set), or the operator runs 500 graded queries in one week while publishing only 1 `Result`. O22a holds in both cases while the adaptive-leakage bound is completely defeated.
- **Proposed fix:**
  1. Define `P_qhold_global` and O22a as an **unconditional lifetime cap on `CustodianRelease`-backed grading runs** (`grade` runs reaching `P_k_cust` releases) per active item set: once an item set reaches `P_qhold_global` total graded runs across its lifetime, custodians stop issuing grading releases for it and publish its shares (retiring/revealing it).
  2. Rename O22a/O22b's label from `"clean"` / `"post-budget (not clean)"` to **`"in-budget"` / `"post-budget"`**, keeping `"clean for P"` exclusively for O12.

---

### New Major Findings

#### NNM1 — Unbounded `P_seal` and `P_cert` in §7.5's operational allowlist let the operator unilaterally undermine `P_param_delay`, mirror-stall alarms, and G5

- **Sections:** §7.3 (line 168), §7.5 (lines 176–178), §13 (line 273), Appendix A (`P_seal`, `P_cert`).
- **Problem:** §7.5 allows the operator alone (without custodian cosignatures) to change `P_seal`, `P_cert`, and `P_budget`, with no hard bounds on `P_seal` or `P_cert`. Because `P_param_delay` is counted in *seals* (§7.5), mirror-stall alarms trigger at `P_seal + P_mmd` (§7.3), `P_release_sla` requires `> P_seal + P_mmd` (Appendix A), and compute certificates publish every `P_cert` seals (§13), unbounded operator control over `P_seal` and `P_cert` lets the operator nullify those guarantees.
- **Scenario:** The operator unilaterally sets `P_seal = 1 second` (collapsing a multi-day `P_param_delay` measured in seals down to minutes), or `P_seal = 1 year` (silencing mirror-stall alarms and breaking `P_release_sla`), or `P_cert = 10^9` (eliminating G5 compute certificates forever).
- **Proposed fix:** Add hard bounds `P_seal_min ≤ P_seal ≤ P_seal_max` and `P_cert ≤ P_cert_max` in §7.5 and Appendix A (or move `P_seal` and `P_cert` out of the operator-only allowlist so only `P_budget` is operator-adjustable without cosignatures).

---

### New Minor Findings

#### NNm1 — O18 (§20) still states a preventive-only conflict bar under one-time keys, and O12 compares non-monotonic `T_ckpt` rather than checkpoint sequence order

- **Sections:** §7.2 (line 163), §15 (E6, line 300), §20 (O12 line 484, O18 line 490).
- **Problem:**
  1. §15 E6 correctly notes that under E1's one-time keys, conflicts are barred up front when known and **detected attributably at reveal** otherwise. O18 in §20 was not updated and still states *"a conflicted panel can't record a staging decision"* — which is unprovable in Quint when author linkage is sealed until reveal.
  2. O12 compares `T_ckpt(release) ≤ T_ckpt(outcome(R))`. Because consecutive checkpoints can be cosigned by different subsets of `P_k_wit` witnesses with up to `P_clock_skew` clock skew, raw median `T_ckpt` is not guaranteed to be monotonic across checkpoint indices; a later checkpoint could have a slightly smaller `T_ckpt` than an earlier one, breaking O12's ordering predicate in Lean.
- **Scenario:** Checkpoint `k` (containing `outcome(R)`) has median `10:00:05`, while checkpoint `k+1` (containing `release(R')`) has median `10:00:04` due to witness-subset clock skew — causing O12 to falsely flag `R` as dirty even though `R'` ran strictly after `R` completed.
- **Proposed fix:** Update O18 in §20 to match §15 E6 (*"barred preventively when conflict is public; detected attributably at reveal under one-time keys"*), and define O12 using checkpoint sequence index `ckpt_seq(release(R')) ≤ ckpt_seq(outcome(R))` (or clamp `T_ckpt[i] = max(T_ckpt[i−1], median_i)` in §7.2).

---

## Verdict

`SPEC.md` v0.3 is **very close — one tiny, surgical patch away from freeze.** Twelve of the fourteen v0.2 confirmation findings are cleanly resolved, the core protocol and cryptography are coherent, and the orchestrator's `post-budget` fallback for NB5 is a sound realization of D44's no-lockout condition once O22a is tightened. Before freezing for Quint, apply this minimal four-item set (and obtain CTO sign-off on the NB5 fallback):

1. **`NNB1`:** Make §16.4 step 5 / O24 mutually attested (Solve VM verifies Grade VM's approved, unquarantined `role: grade` attestation before encrypting to `pk_grade`).
2. **`NNB2`:** Change O22a (and §16.7 / Appendix A) to bound **cumulative lifetime `CustodianRelease`-backed grading runs** per item set (not published `results` per period) and rename O22a's `"clean"` label to `"in-budget"` to avoid colliding with O12.
3. **`NNM1`:** Add hard bounds on `P_seal` and `P_cert` in §7.5 / Appendix A (or move them out of the operator-only allowlist).
4. **`NNm1`:** Align O18's wording in §20 with §15 E6's retroactive detection under one-time keys, and use `ckpt_seq` (or monotonic `T_ckpt`) in O12.

Once those four edits land, **freeze the spec and start the Quint models** — no further design review round is needed.

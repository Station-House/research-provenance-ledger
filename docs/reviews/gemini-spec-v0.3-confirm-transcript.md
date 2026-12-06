# Neon: confirmation round 2 on SPEC.md v0.3
Same conversation as the v0.1 review (e5e5b0b8-bec3-4482-b3aa-4942d6474420), 2026-12-05

## User

<USER_REQUEST>
# Confirmation round 2: SPEC.md v0.3

Thanks again, Neon. Your confirmation round was right on every point. `SPEC.md` is now v0.3 (pulled into this workspace); **Appendix C** maps each of NB1–NB5, NM1–NM6 and Nm1–Nm3 to its fix. One fix is marked as the orchestrator's reading, pending the CTO's confirmation: NB5's fallback. When the fresh pool is empty, submissions run on the retired set and are labelled "post-budget (not clean)". They are never refused, which is the CTO's no-lockout condition.

Please write `docs/reviews/gemini-spec-v0.3-confirm.md` with:
- a table: finding ID | resolved / partially / not resolved | note, for NB1–NB5, NM1–NM6, Nm1–Nm3;
- any **new** findings the v0.3 edits introduced (NNB* / NNM* / NNm*), each with section, problem, scenario and fix. Hold a high bar: report only things that would make the Quint/Lean models wrong, or a guarantee unsound;
- a verdict: is v0.3 ready to freeze for the Quint models? If not, list the minimal remaining set.

Don't edit any other file.
</USER_REQUEST>
<ADDITIONAL_METADATA>
The current local time is: 2026-12-05T23:11:22-08:00.
</ADDITIONAL_METADATA>

<details><summary>Thinking</summary>

Reviewing the v0.3 specification thoroughly, particularly the fallback mechanisms, seal checks, checkpointing timings, and revocation quarantine overrides. Initial assumption assumes logical consistency, but potential soundness bugs may lurk within the complex post-budget handling and quarantine states that require strict verification across all enumerated requirements.



</details>

**Tool call:** `{"name": "read_file", "args": {"EndLine": 800, "Path": "<workspace>/SPEC.md", "StartLine": 1}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:11:26-08:00
Completed At: 2026-12-05T23:11:26-08:00
Partial read (lines 1-664 of 664). Showing bytes 0-46080 of 65168 in this line range, truncated at the 46080-byte limit. To read the rest of this line range, call this tool again with the same StartLine and EndLine and ByteOffset=46080.
1: # Research Provenance Ledger: design specification
2: 
3: **Version 0.3 (draft) · 2026-12-05 · the CTO, with Claude (the orchestrator)**
4: 
5: This is a draft. v0.1 had a cross-model review (Neon, `docs/reviews/gemini-spec-v0.1.md`), and v0.2 a confirmation round (`docs/reviews/gemini-spec-v0.2-confirm.md`); this version applies both. Appendices B and C map each finding to its fix. Not frozen. It comes from the design brainstorm in `docs/brainstorm.html`, which keeps the decision history and diagrams. Where the two disagree, this document wins.
6: 
7: **Conventions**
8: - Rulings marked *the CTO* are decided. New proposals are marked *the orchestrator's reading* until confirmed.
9: - IDs: `D` decision, `G` guarantee, `A` assumption, `X` defection, `E` disclosure rule, `O` formal obligation, `P_` parameter.
10: - Every number this design introduces is a named parameter in Appendix A. **Hard bounds** are constants that no `ParamChange` can cross (§7.5).
11: - **Time** always means checkpoint time `T_ckpt` (§7.2) or drand round time, never a time an operator wrote into a record.
12: - **Edges point from child to parent** (`model —trained_on→ dataset`). "Descendant of X" means "reaches X by following lineage edges."
13: - Sections marked **[stub]** wait on outside work and say what they wait on.
14: 
15: ---
16: 
17: ## 1. Summary
18: 
19: The Research Provenance Ledger (RPL) is a public, append-only, witnessed **transparency log** of research process facts for an open DI (digital intelligence) research lab:
20: - what was planned and what ran;
21: - what it consumed and what it produced;
22: - what it was built from, and what supports or refutes what.
23: 
24: It is modelled on Certificate Transparency, not on a blockchain. The log carries small structured records and content digests. Content itself lives off the log, in content-addressed storage (§7.1).
25: 
26: The RPL guarantees **process integrity**: nobody, the operator included, can forge process facts after the fact. Defection becomes either detectable or self-disclosing. It does **not** decide whether research is good; that stays a human and DI judgement made elsewhere (for Stationhouse, by its consensus engine).
27: 
28: Every guarantee states a bound or a detection probability under named assumptions. The design principle: don't ask "will they defect?" but "what's the biggest defection they could get away with, and how bad would it be?"
29: 
30: ## 2. Goals and non-goals
31: 
32: **Goals**
33: 1. **Operator honesty (first priority, D2).** The operator can't rewrite, backdate, fork or silently drop records. It can't read hidden tests or answer keys. It can't suppress or indefinitely delay disclosure.
34: 2. **Contributor integrity (main open design problem, D2).** Fabrication, selective reporting, outcome switching, leakage and collusion are detectable or self-disclosing.
35: 3. **Lineage.** The DAG is an ontology of the state of open DI research (D38), with lineage edges that support retraction, taint and contamination checks.
36: 4. **Held-out evaluation the operator can't leak** (D25, D29), at the scale of many benchmarks, with **no per-item human work for custodians** (D40).
37: 5. **Low friction.** Record by default; require only where a guarantee is claimed (D5, D9, D11).
38: 6. **Open and checkable.** Code and formalism are open source here (D1, D15). Anyone can verify.
39: 
40: **Non-goals**
41: - Judging research quality or value.
42: - Anything about research done off-platform or by closed labs.
43: - Correctness of re-executed GPU training runs, beyond the experimental tier G4b (D4).
44: - Replicated BFT consensus (triggers in §7.7).
45: 
46: ## 3. Actors and roles
47: 
48: | Actor | Role |
49: |---|---|
50: | **Operator** | Stationhouse. Runs the sequencer, runners, identity provider and storage; leases compute; owns model-API accounts (D27) |
51: | **Contributor** | Human or DI researcher with a pseudonymous key per scope (§17) |
52: | **Replayer** | Re-executes sampled work (§12). Beacon-drawn and independent of the target's lineage |
53: | **Witness** | Independent partner. Cosigns a checkpoint, with its own timestamp, only if the checkpoint extends what it last saw; publishes cosigned checkpoints to a mirror (§7.3–7.4). Sees only hashes. Fully automated |
54: | **Custodian** | Independent partner. Holds one key share; runs an **automated** service that releases its share only into approved attested environments, or at reveal (§16). Stores no ciphertext. No human acts per item |
55: | **Verifier** | Expert who checks a held-out item's answer key (§18) |
56: | **Safety panel** | Stages hazard disclosure within hard caps; can't suppress (§15) |
57: | **Reader** | Anyone. The guarantees exist for readers |
58: 
59: **Partner condition (D7):** witnesses and custodians must have no incentive to help the operator defect, must be provably trustworthy institutions (universities, nonprofits, and the like), must publish conflict-of-interest declarations, and must never compete on or contribute to material they hold keys for. One institution may hold both roles; the roles count separately.
60: 
61: **Partner labour (D40):** witness and custodian duties are run by software. Humans act only to join, leave, rotate keys, and approve or revoke evaluation images (§16.3). They never act per item, per run or per reveal.
62: 
63: ## 4. Threat model
64: 
65: | Actor | Modelled as | Bound |
66: |---|---|---|
67: | Operator | Adversarial for integrity, secrecy and suppression | — |
68: | Witnesses | Byzantine up to `f_wit` | `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`: the first term for non-equivocation, the second for ch
…[truncated]
```

</details>

**Tool call:** `{"name": "read_file", "args": {"ByteOffset": 46080, "EndLine": 664, "Path": "<workspace>/SPEC.md", "StartLine": 1}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:11:31-08:00
Completed At: 2026-12-05T23:11:31-08:00
Partial read (lines 1-664 of 664). Showing bytes 46080-65168 of 65168 in this line range.
s falsifiable vacuity witnesses**; the most important are listed in §20.1.
469: 
470: | ID | Obligation | Where |
471: |---|---|---|
472: | O1 | Run-family completeness: a result's displayed N equals `max(Σ planned_n, number of dispatches)` under its declaration, live, including failed, overdue and never-launched slots | Quint → Lean |
473: | O2 | Ordering: declaration before dispatch request before dispatch before outcome; one outcome per dispatch | Quint → Lean |
474: | O3 | Unpredictability: every seed or sample beacon round `r` satisfies `round_time(r) > T_ckpt(commitment) + P_clock_skew` (and `≤ … + P_beacon_lag`), where the commitment is the irrevocable dispatch request or the outcome | Quint → Lean |
475: | O4 | Taint is exact along taint-propagating edges, in both directions | Lean |
476: | O5 | Replayer independence over key-rotation classes, within `P_lineage_excl_depth`, with the external-pool fallback | Quint → Lean |
477: | O6 | Contamination: a model's training lineage (taint-propagating edges, plus trajectories from `evaluated_on`) contains no item of an **active** holdout of the target benchmark, mapped across commitment, bundle and item digests | Lean |
478: | O7 | Per-key (closed over rotation) held-out queries per item set ≤ `P_qhold` per `P_qhold_period`; the excess is paced, not refused | Quint |
479: | O8 | Compute: receipts are disjoint; `0 ≤ attributed ≤ total`; flagged iff the unaccounted share is > `P_unaccounted_max` | Lean |
480: | O9a | Log liveness: every receipted record is in a mirrored checkpoint by receipt time + `P_mmd`, or there's an attributable fault | Quint |
481: | O9b | Run liveness: every dispatch-request slot has an outcome, or is flagged overdue after `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]` | Quint |
482: | O10 | Release by role. `solve`: problem-key share only, for a witnessed dispatch. `grade`: grading-key share only, for a witnessed dispatch, with zero egress and a valid solve attestation. `sealcheck`: shares only for an unaccepted seal whose ciphertext was verified on an independent mirror. `sensitive`: no held-out shares. Every release goes to an unquarantined approved measurement with a fresh nonce, **after** its `CustodianRelease` is in a witnessed checkpoint | Quint |
483: | O11 | Exposure completeness: every release for an item adds its declared providers to the item's exposure set, at release time | Quint → Lean |
484: | O12 | Clean for P ⇔ no other run's release naming P for that item has checkpoint time ≤ `T_ckpt(outcome(R))` | Lean |
485: | O13 | Reveal matches commitment; any `P_k_cust` VSS-valid shares reconstruct the key; fewer reveal nothing; a corrupted share is detected | Lean |
486: | O14 | Re-sharing `(k1, n1) → (k2, n2)` preserves the secret; fewer than k1 old shares plus fewer than k2 new shares reveal nothing | Quint → Lean |
487: | O15 | Bounded disclosure: every seal reveals by its frozen deadline, whatever the operator does (published ciphertext + automatic shares); no record extends it | Quint → Lean |
488: | O16 | Parameter governance: every non-allowlisted change carries `P_k_cust` custodian cosignatures, takes effect ≥ `P_param_delay` seals later, respects hard bounds, and never alters frozen item deadlines | Quint |
489: | O17 | Metric binding: a result whose metric differs from its revealed plan's committed metric is labelled | Quint |
490: | O18 | Conflict bar: a conflicted panel can't record a staging decision; the default (E6) applies; every decision is logged | Quint |
491: | O19 | Retirement: an item set whose count of runs reaching `P_k_cust` releases exceeds `P_exposure_max` is revealed at the next reveal window | Quint |
492: | O20 | Retraction authority: a retraction is valid only from an authorized class; it never cancels a reveal; `Reinstate` semantics | Quint → Lean |
493: | O21 | A plan with a dispatch request is revealed by its last outcome or `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]`; a result citing an unrevealed plan is rejected | Quint |
494: | O22a | Security (unconditional): results labelled clean on an item set number ≤ `P_qhold_global` per period, across all identities | Quint |
495: | O22b | UX (conditional): whenever the fresh pool is non-empty, reaching `P_qhold_global` rotates to a fresh set; otherwise submissions run on the retired set labelled post-budget. No submission is refused | Quint |
496: | O23 | Time accuracy: if `2·f_wit < P_k_wit`, then `T_ckpt` lies between the minimum and maximum honest cosignature timestamps | Lean |
497: | O24 | Handoff integrity: a grade VM grades only an output encrypted to its attested key and signed by a solve attestation for the same dispatch | Quint |
498: | O25 | Quarantine: a single-custodian quarantine blocks releases to that measurement until `P_k_cust` custodians override it; quarantines reach custodians without the sequencer | Quint |
499: 
500: ### 20.1 Key vacuity witnesses (from review)
501: | Obligation | Must fail | Must pass |
502: |---|---|---|
503: | O1 | 1 declaration, 3 dispatches (pass, fail, overdue), result shows N = 1 | Shows N = 3 |
504: | O2 | Duplicate outcome; dispatch before declaration | Declaration → request → dispatch → outcome |
505: | O3 | Round public before the commitment's checkpoint time, appended in a later leaf | Round time > checkpoint time + skew |
506: | O4 | A 3-hop descendant of a retracted node left untainted | A node reachable only via `supports`, `cites` or `supersedes` stays untainted |
507: | O5 | Replayer is a rotated key of an ancestor's author | Independent key |
508: | O6 | Training on a trajectory from a held-out eval, or on an item of an active holdout | Fine-tuning on a retired holdout |
509: | O8 | Unaccounted share of 0.9 not flagged | Share ≤ `P_unaccounted_max`, disjoint receipts 
…[truncated]
```

</details>

<details><summary>Thinking</summary>

Evaluating version 0.3 specifications through strict formal methods and cryptographic scrutiny. Verifying whether prior protocol vulnerabilities are fully resolved while searching for newly introduced soundness flaws or formal model discrepancies.

Initial assessment of the median timestamp bound initially seemed sound under even quorum sizes, but odd quorum parameters require deeper algebraic verification of fault bounds. Testing whether asymmetric witness distributions allow Byzantine values to shift the median outside the valid honest interval.

Algebraic evaluation of median timestamp bounds confirms resilience under valid witness distributions. Shifting focus to protocol §16.4 step 5, re-verifying whether the attested ephemeral key binding strictly prevents operator tampering during the solve-to-grade handoff.

Scrutiny of protocol §16.4 step 5 reveals a critical secrecy flaw: while the grade side verifies output integrity, the solve side lacks validation that the recipient key belongs to an approved, unquarantined grade entity. An adversarial operator could substitute their own public key to intercept encrypted candidate outputs, bypassing Private-tier secrecy entirely.

O24 enforces only one-sided verification where the grade side validates the solve attestation, leaving the solve side unequipped to verify the grade entity's hardware measurement. Without reciprocal validation against an approved role image, adversarial operators can substitute arbitrary keys to intercept and decrypt sensitive candidate outputs. Cross-checking mirror validation under protocol §15 confirms proper role partitioning, but the missing solve-to-grade attestation check remains a severe soundness vulnerability.

Reviewing protocol §15 and O10 reveals a potential conditional deadlock during 1-of-1 bootstrap: O10 restricts `sealcheck` releases strictly to ciphertexts verified on an independent mirror, whereas §15 permits bootstrap operators to hold ciphertexts directly below specific quorum thresholds. Cross-referencing bootstrap state requirements against mirror availability to determine whether this discrepancy causes a formal model violation or remains safely partitioned outside the main operational invariants.

Evaluating `SealCheck` egress vectors against allowlisted mirror constraints, where the deterministic image architecture prevents arbitrary data exfiltration during ciphertext fetches. Finalizing NB3 validation as resolved before transitioning to the remaining hash-only witness semantics in §7.6.

Scrutinizing NB5 fallback mechanics in §16.7 and O22. While `P_qhold` paces heavy users without refusing requests, reaching `P_qhold_global` forces item set retirement and fresh rotation. Re-evaluating the post-budget fallback state to ensure unlabeled submissions on retired sets cannot compromise the primary security invariant (O22a) governing clean adaptive leakage bounds.

Analyzing the interaction between global rate limits and item set retirement, where retired sets transition to revealed public status. Investigating whether post-budget submissions executed on publicly revealed sets preserve unconditional leakage bounds, or if period-based reset windows introduce cross-period timing attacks.

Period-based resetting of global query caps permits query counts to accumulate across epochs without triggering set rotation, exposing a severe vulnerability where lifetime adaptive leakage scales unboundedly while query responses retain misleading clean labels. Furthermore, terminology collision between O12 and O22a obfuscates the distinction between API provider exposure history and post-budget status.

O22a defines security over published results rather than executed queries, exposing a soundness loophole where unrecorded intermediate evaluations can overfit hidden sets before a single clean-labelled result is published. This definition mismatch permits arbitrary unrecorded queries without violating the global budget threshold.

Counting published result records instead of total custodian-backed grading runs creates an adaptive overfitting vector, as dropped records bypass global rate limits. Furthermore, period-based resetting allows lifetime leakage to accumulate across epochs on the same unretired set. Enforcing a lifetime cap per item set closes the gap, ensuring fallback execution on revealed sets remains sound without overloading legacy labels.

Cross-referencing §12.3 dispute adjudicator selection against D40 partner labor constraints. Automated software replay across independent partner hardware resolves initial consistency fears, confirming validity for external replayer pools. Focusing next on NM2 evaluation image revocation vectors to test for single-custodian denial-of-service risks.

Quarantine logic relies on threshold overrides, where malicious single-custodian holds trigger rotation rather than permanent denial-of-service. Evaluating bootstrap behavior under low-quorum constraints confirms standard liveness tradeoffs without compromising core safety invariants.

Analyzing O12 and O19 specifications for clean provider runs. Initial check on timestamp ordering confirms safety under strict sequential execution, but concurrent run bounds require tighter timestamp verification.

Clock skew can invert raw timestamp comparisons between consecutive checkpoints due to minor witness variance. Log sequence ordering resolves this by proving strict causal precedence, rendering wall-clock jitter harmless. Transitioning to NM4 to evaluate dispatch plan commitments and seed collision risks against custody sealing mechanisms.

Seed hashing mechanics and timeout boundaries in dispatch verification successfully clear O1, O9b, and O21 invariants. Shifting to NM5 parameter change checks, allowing the operator unilateral modification over the ledger seal period while delay rules depend on seal counts exposes a circularity vulnerability where seal frequency modifications instantly compress future activation windows.

Unbounded operator control over seal periods allows manipulation of parameter delay windows and mirror-stall alarms. Enforcing strict upper and lower bounds on seal periods and compute certificates resolves this parameter manipulation vulnerability. Transitioning to sensitive-run mode evaluation under D43 to verify enclave-generated key splitting and direct mirror egress paths.

Enclave-generated VSS shares sent directly to independent mirrors via pinned TLS prevent operator interception of plaintexts, but research workloads executing with network egress under sensitive roles introduce severe exfiltration risks. Scrutinizing whether unconstrained network access within sensitive run modes violates isolation guarantees by allowing outbound data leakage past the mirror boundary.

Research container isolation prevents untrusted code from accessing signing keys. Direct transmission of secret shares to custodians over pinned TLS ensures liveness even if sequencer nodes censor disclosure seals. Founder quorum thresholds for key retraction properly prevent operator or founder seats from acting alone, confirming soundness for the recipient registry initialization.

Scrutiny of protocol O18 reveals a specification discrepancy where the model lacks an attributable reveal fallback for encrypted author identities, relying solely on an unprovable preventive check. Checking hygiene item consistency across section references confirms prior typographical corrections, aligning verification scope with the updated formal invariants.

Reviewing parameter completeness across Appendix A and §20 verifies that deprecated thresholds are fully removed and all active rate-limiting and witness constants match spec requirements. Final sweep confirms zero residual references to retired variables, closing out the formal audit scope cleanly.

Cross-verification confirms complete parameter coverage between Appendix A and the main text. Re-evaluating NNB1 against formal soundness invariants, confirming that Solve-side lack of Grade-image attestation verification in O24 breaks Private-tier secrecy by permitting adversarial key substitution.

Mutual attestation requirements added to §16.4 and O24 to prevent adversarial grade-key substitution and secure Private-tier confidentiality. O22a revised to count cumulative custodian-backed grading runs over an item set's lifetime rather than periodic published results, closing the adaptive overfitting loophole caused by dropped records and period-based query resets.

Terminology collision between O22a and O12 requires distinct state predicates (`in-budget` versus `post-budget`) to prevent conflating provider exposure with budget exhaustion. Restating O22a to count cumulative lifetime custodian releases rather than periodic records ensures cryptographic soundness without locking out user experiences. Additionally, unbounded operator control over seal periods and compute certificates permits the manipulation of delay windows and mirror-stall alarms, necessitating strict bounds on parameter adjustments to preserve system invariants.

Updating O18 in §20 to reflect retroactive detection under one-time keys, resolving the contradiction with §15 E6 where author identities remain hidden until reveal. Clamping checkpoint timestamps monotonically via sequence index comparison in O12 prevents clock-skew inversions during verification.

Comprehensive audit of all invariants (O1 through O25) confirms overall architectural soundness, with only four minimal, localized patches remaining before formal specification freeze. Finalizing validation of remaining invariant branches and preparing the consolidated remediation set for implementation.



</details>

**Tool call:** `{"name": "write_file", "args": {"Content": "# Confirmation Round 2: Research Provenance Ledger (`SPEC.md` v0.3)\n\n**Reviewer:** Gemini \u00b7 **Target:** `SPEC.md` v0.3 (2026-12-05) \u00b7 **Prior round:** `docs/reviews/gemini-spec-v0.2-confirm.md`\n\n---\n\n## Finding-by-Finding Confirmation\n\n| Finding ID | Status | Note |\n|---|---|---|\n| **NB1** | **resolved** | Witness bound tightened to `f_wit < min(2\u00b7P_k_wit \u2212 P_n_wit, P_k_wit / 2)` across \u00a74, \u00a76, and \u00a77.4, and O23 formalizes median-time accuracy in Lean. The math holds for all `m \u2265 P_k_wit` cosignatures. |\n| **NB2** | **partially** | \u00a716.2 now includes the pinned reference spec/hashes in the grading bundle, and \u00a716.4 step 5 / O24 authenticate Solve\u2192Grade for integrity. However, neither \u00a716.4 step 5 nor O24 requires the **Solve VM** to verify the Grade VM's approved, unquarantined `role: grade` attestation before encrypting to `pk_grade` \u2014 leaving Private-tier secrecy broken against an operator supplying its own public key (`NNB1`). |\n| **NB3** | **resolved** | `SealCheck` fetches ciphertext directly from an allowlisted independent mirror over pinned TLS with zero other egress, custodians verify availability independently, semantic-validity scope is accurately stated (\u00a715), and O10 cleanly partitions releases by `EvalImage.role`. |\n| **NB4** | **resolved** | \u00a77.6 keeps witnesses strictly hash-only and moves drand round-bound rejection to verifiers, replayers, and custodians' services. |\n| **NB5** | **partially** | Splitting O22a/O22b, replacing `P_qhold_floor` with per-key pacing (O7), and falling back to the revealed retired set labelled `post-budget` (the orchestrator's reading of D44) cleanly resolves the unsatisfiability and honors the CTO's no-lockout condition. However, O22a counts published `results` *per period* rather than cumulative `CustodianRelease`-backed grading runs over an item set's lifetime (breaking the adaptive-leakage`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:13:40-08:00
Completed At: 2026-12-05T23:13:41-08:00
Created file.
```

</details>

**Tool call:** `{"name": "run_command", "args": {"CommandLine": "git status --short", "WaitMsBeforeAsync": 5000, "toolSummary": "Check git status"}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:13:46-08:00
Completed At: 2026-12-05T23:13:46-08:00
Command exited with code 0.

Command output:
?? docs/reviews/gemini-spec-v0.3-confirm-prompt.md
?? docs/reviews/gemini-spec-v0.3-confirm.md

```

</details>

## Neon

I have completed confirmation round 2 on [SPEC.md](<workspace>/SPEC.md) v0.3 and written the report to [gemini-spec-v0.3-confirm.md](<workspace>/docs/reviews/gemini-spec-v0.3-confirm.md).

### Summary

- **v0.2 Finding Confirmation:** 11 of the 14 findings from [gemini-spec-v0.2-confirm.md](<workspace>/docs/reviews/gemini-spec-v0.2-confirm.md) are cleanly **resolved** (`NB1`, `NB3`, `NB4`, `NM1`–`NM6`, `Nm1`, `Nm3`) and 3 are **partially** resolved (`NB2`, `NB5`, `Nm2`).
- **4 High-Bar New Findings (`NNB1`–`NNB2`, `NNM1`, `NNm1`):**
  - **NNB1 (Blocker):** §16.4 step 5 and O24 are one-sided (Grade verifies Solve), never requiring the **Solve VM** to verify the Grade VM's unquarantined, approved `role: grade` attestation before encrypting to `pk_grade` — letting an adversarial operator supply its own public key and decrypt Private-tier outputs.
  - **NNB2 (Blocker):** The orchestrator's `post-budget` fallback for NB5 is sound, **but** O22a counts published `results` *per period* instead of **cumulative lifetime `CustodianRelease`-backed grading runs** per item set (allowing adaptive overfitting across periods or by dropping `Outcome`/`Result` records), and overloads O12's `"clean"` label (use `"in-budget"` / `"post-budget"`).
  - **NNM1 (Major):** Unbounded `P_seal` and `P_cert` in §7.5's operator-only allowlist let the operator unilaterally collapse `P_param_delay` (measured in seals), silence mirror-stall alarms (`P_seal + P_mmd`), or disable G5 compute certificates.
  - **NNm1 (Minor):** O18 in §20 wasn't updated to match §15 E6's retroactive conflict detection under one-time keys, and O12 compares raw median `T_ckpt` (which can be slightly non-monotonic across witness subsets) rather than checkpoint sequence order `ckpt_seq`.
- **Verdict:** One surgical 4-item patch away from freeze (plus CTO confirmation of the NB5 fallback). Once `NNB1`, `NNB2`, `NNM1`, and `NNm1` are applied, the spec is ready to freeze for Quint with no further design review round needed.

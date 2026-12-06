# Research Provenance Ledger: design specification

**Version 0.1 (draft) · 2026-12-05 · the CTO, with Claude (the orchestrator)**

This is a draft. It has had no cross-model review yet, and it is not frozen. It comes from the design brainstorm in `docs/brainstorm.html`, which keeps the decision history and the diagrams. Where the two disagree, this document wins once frozen.

**Conventions**
- Rulings marked *the CTO* are decided. Rulings marked *the orchestrator's reading* are proposals awaiting confirmation.
- IDs: `D` decision, `G` guarantee, `A` assumption, `X` defection, `E` disclosure rule, `O` formal obligation, `P_` parameter.
- Every number this design introduces is a named parameter in Appendix A. No number appears inline without its name.
- Sections marked **[stub]** wait on outside work and say what they wait on.

---

## 1. Summary

The Research Provenance Ledger (RPL) is a public, append-only, witnessed **transparency log** of research process facts for an open DI (digital intelligence) research lab:
- what was planned, and what ran;
- what it consumed, and what it produced;
- what it was built from, and what supports or refutes what.

It is modelled on Certificate Transparency, not on a blockchain.

The RPL guarantees **process integrity**: process facts can't be forged after the fact by anyone, the operator included. Defection becomes either detectable or self-disclosing. It does **not** decide whether research is good. That stays a human and DI judgement, made elsewhere (for Stationhouse, by the semantic consensus engine).

Every guarantee states a bound or a detection probability under named assumptions. Design principle: don't ask "will they defect?" but "what's the biggest defection they could get away with, and how bad would it be?"

## 2. Goals and non-goals

**Goals**
1. **Operator honesty (first priority, D2).** The operator can't rewrite, backdate, fork or silently drop records, and can't read held-out evaluation material.
2. **Contributor integrity (main open design problem, D2).** Fabrication, selective reporting, outcome switching, leakage and collusion are detectable or self-disclosing.
3. **Lineage.** The DAG is an ontology of the state of open DI research (D38). Its lineage edges support retraction, taint and contamination checks.
4. **Held-out evaluation the operator can't leak** (D25, D29), at the scale of many benchmarks.
5. **Low friction.** Record by default, require only where a guarantee is claimed (D5, D9, D11).
6. **Open and checkable.** Code and formalism are open source in this repository (D1); anyone can verify.

**Non-goals**
- Judging research quality or value.
- Anything about research done off-platform, or by closed labs.
- Correctness of training runs re-executed on GPUs, beyond the experimental tier G4b (D4).
- Replicated BFT consensus. Moving to it follows the triggers in §7.5.

## 3. Actors and roles

| Actor | Role |
|---|---|
| **Operator** | Stationhouse. Runs the sequencer, runners and storage; leases compute |
| **Contributor** | Human or DI researcher with a pseudonymous key per scope (§17) |
| **Replayer** | Re-executes sampled work (§12). Drawn by beacon; independent of the target's lineage |
| **Witness** | Independent partner that cosigns checkpoints only if they extend what it last saw (§7.2). Sees only hashes |
| **Custodian** | Independent partner holding key shares for held-out and delayed material. Releases only into attested environments or at reveal (§16) |
| **Verifier** | Expert who checks a held-out item's answer key (§18) |
| **Safety panel** | Stages hazard disclosure; can't suppress it (§15, D37) |
| **Reader** | Anyone. The guarantees exist for readers |

**Partner condition (D7):** witnesses and custodians must have no incentive to help the operator defect, must be provably trustworthy institutions (universities, nonprofits, and the like), must publish conflict-of-interest declarations, and must never compete on or contribute to material they hold keys for. One institution may be both a witness and a custodian; the roles count separately.

## 4. Threat model

| Actor | Modelled as | Main defections |
|---|---|---|
| Operator | Adversarial for integrity and secrecy | Rewriting, equivocating, dropping outcomes, leaking held-out material, suppressing results |
| Contributor | Adversarial | XA–XI (§4.1) |
| Witnesses, custodians | Up to `P_k − 1` may collude | Equivocation, leaking (bounded by thresholds) |
| Silicon vendors, compute providers | **Honest but imperfect** (D33): trusted for secrecy, never adversaries; results may be nondeterministic or buggy | none modelled; reproducibility is an engineering problem |
| Model API providers | Honest but exposed: every call sends the item to them | None modelled. Exposures are recorded (§16.5) |

### 4.1 Contributor defections

| ID | Defection | Lever | Residual |
|---|---|---|---|
| XA | Fabrication through code (hardcoded scores, wrong evaluation) | Code and digest public for every result | Review (outside the RPL) |
| XB | Selective reporting (best of N) | Run-family completeness (O1): every result reports N | XB′ |
| XB′ | Search off-platform, "confirm" once on-platform | Beacon seeds (O3) + sealed holdouts (§16) | Adaptive overfitting, bounded by `P_qhold` and A-id |
| XC | Outcome switching / HARKing | Metric committed before dispatch; mismatches labelled | — |
| XD | Leakage / contamination | Contamination check over lineage (O6) | Undeclared inputs, closed by hermetic replay |
| XE | Sybils and collusion | Beacon-drawn replayers outside the lineage (O5) | A-id |
| XF | Priority theft and front-running | Timestamped commitments | — |
| XG | Poisoned artifacts | Retraction taints descendants (O4) | Detection |
| XH | Compute misuse | Declared workload vs. receipts (G5) | Misuse that looks like the declared workload |
| XI | Gaming formal verification (`sorry`, axioms, vacuous specs) | Axiom policy, pinned reference, two-sided vacuity witnesses (§18) | Correctness of the reference spec |

Custody-specific defections XJ–XO are in §16.6.

## 5. Guarantees

| Tier | Guarantee | Strength | Rests on | v1 (D4) |
|---|---|---|---|---|
| G1 | No undetected rewrite, backdating or split view | cryptographic | A-log, A-mirror, witnesses | in |
| G2 | Decisions made by an external engine are carried as opaque records; replayable by that engine | deterministic (external) | the engine | referenced |
| G3 | Plans and lineage are committed before results; abandoned plans are visible | cryptographic + ordering | A-log, A-hash, A-beacon | in |
| G4a | Deterministic work (proof checks, CPU evals) re-verified exactly, on varied hardware | exact | A-checker | in |
| G4b | GPU work re-executed within tolerance (sampled segment replay) | statistical, weak against an adversary | A-provider, `P_tol` | **experimental** |
| G5 | Every compute unit traced to a logged dispatch; the unaccounted remainder is bounded and published | bounded | A-billing | in |
| G6 | Committed material provably existed, unchanged, at commit time | cryptographic | A-hash, A-log | in |

### 5.1 Operator honesty statement

**The operator can't do these things without being detected:**
- rewrite or backdate a record (G1);
- show different readers different histories (G1);
- drop an outcome after a receipt;
- change parameters retroactively (§7.4);
- choose seeds or replication samples after seeing results (A-beacon);
- read held-out material or answer keys (§16);
- delay disclosure past a class cap (§15).

**The operator can still do these things, with mitigations:**
- refuse a submission before issuing a receipt (detectable only operationally; repeated incidents are a §7.5 trigger);
- leave a dispatch unrun (it shows as overdue, O9);
- choose which submissions to run (every dispatch is logged, so completeness binds the operator too);
- be the only sequencer until witnesses exist.

## 6. Assumptions register

Every guarantee names its assumptions. An unknown unknown should surface as a violated assumption.

| ID | Assumption | Used by |
|---|---|---|
| A-log | The log is append-only and doesn't equivocate. Proved for the engine's log model; imported after that corpus freezes (D3) | G1, G3, G6 |
| A-mirror | The public checkpoint mirror is append-only and shows every reader the same contents | G1 |
| A-beacon | drand round *r* is unpredictable until published | G3, §12 |
| A-hash, A-sig | SHA-256 is collision-resistant; signatures are unforgeable. Post-quantum migration is open (Q7) | all |
| A-id | The identity provider imposes Sybil cost `P_sybil` (§17) | XB′, XE, `P_qhold` |
| A-billing | Provider metering is honest | G5 |
| A-provider | Compute providers are honest but imperfect (D33) | G4b, §16 |
| A-tee | Confidential-VM isolation and attestation hold against parties without physical access | §16 |
| A-custody | Fewer than `P_k_cust` custodians collude; fewer than `P_k_grade` collude on grading | §15, §16 |
| A-env | An attested environment enforces its egress allowlist | XK |
| A-proxy | Sandbox network isolation routes all egress through the recording proxy | §11, XD |
| A-checker | The Lean kernel, TLC/Apalache and the Quint checker are sound for benchmark items | G4a (§18) |
| A-zdr | API providers honour no-training / zero-retention terms (strengthens "clean"; not a gate, D27) | §16.5 |

## 7. Log substrate

### 7.1 Sequencer and checkpoints
- A C2SP `tlog-tiles` Merkle log with `signed-note` / `tlog-checkpoint` checkpoints.
- Checkpoints are sealed every `P_seal` (its own parameter, independent of any engine epoch, D13).
- Signed inclusion receipts with maximum merge delay `P_mmd`. Censorship after a receipt is an attributable fault.
- **Import plan (D3):** the log model, its non-equivocation proofs and the tlog Rust implementation move here from the semantic consensus repository *after* that repository's proof corpus is reviewed and frozen. Until then this spec treats them as assumption A-log, and that repository will later depend on this one.

### 7.2 Witnesses
- k-of-n C2SP `tlog-witness` cosigning (`P_k_wit` of `P_n_wit`, with `2·P_k_wit > P_n_wit`).
- Two inconsistent cosigned checkpoints need the sequencer's key plus at least `2·P_k_wit − P_n_wit` witness keys.
- Witnesses see only hashes, so the role is cheap and automated.
- **Bootstrap:** a single external witness plus the public mirror already makes equivocation require that witness's collusion.

### 7.3 Public mirror
Each seal's checkpoint is also published to an independent append-only channel, such as a public Git repository. The verifier CLI:
- checks consistency proofs;
- pins the mirror head it last saw;
- treats a checkpoint as unverified until it is mirrored, alarming after `P_seal + P_mmd`.

### 7.4 Parameter changes
Signed `ParamChange` records take effect at least `P_param_delay` seals after they are sealed.

### 7.5 Triggers for replicated BFT
Any of these is a trigger:
- outside parties' funds or compute flow through RPL-gated decisions, and they reject the operator as liveness arbiter;
- censorship incidents exceed `P_censor_tol`;
- the stakes make the operator a bribery target.

### 7.6 Randomness
drand, through a two-stage seal: a seal names a future round, and the beacon record is appended once that round is published. Anything a beacon seeds is fixed only after the inputs it applies to are sealed.

## 8. Research ontology

The DAG is an ontology of the state of open DI research (D38). The record-level schema is **[stub]** (§9). This section fixes the concepts.

### 8.1 Core node kinds

| Kind | Examples |
|---|---|
| Dataset | Pre- and post-training data, preference sets, eval sets (public, semi-private, private) |
| Environment | RL environments, simulators, sandboxes, eval harnesses |
| Pipeline | Post-training, RL and data pipelines (code + config) |
| Model | Checkpoints, adapters, fine-tunes |
| Run | Declared dispatches; exploratory sessions |
| Result | Typed metric rows: benchmark scores, speedrun times, competition entries |
| Finding | Structured statements with evidence edges, qualitative ones included (e.g. mech-interp) |
| Write-up | Notes, reports, papers. They cite results and findings |
| Competition | Speedruns and challenges: rules, target, leaderboard |

### 8.2 Core edge kinds

| Edge | Meaning | Taint propagates? |
|---|---|---|
| `derived_from`, `trained_on`, `evaluated_on`, `ran_in` | Lineage | yes |
| `supports`, `refutes`, `replicates`, `fails_to_replicate` | Epistemic | no (flagged for review) |
| `supersedes`, `retracts` | Versioning, retraction | `retracts` starts taint |
| `cites` | Credit | no |

### 8.3 Extension
A fixed core plus a **registry of extension kinds** that projects add (D39, the orchestrator's reading). Every extension kind declares which core kind it specializes. So lineage, taint, disclosure and contamination semantics apply to unknown kinds unchanged, and extensions can't weaken a guarantee.

## 9. Records [stub]

The record schema and the item lifecycle wait on the semantic consensus integration PR. Some of their structure may fall out of it (the CTO, 2026-12-05).

The working set from the brainstorm is:
- `Declaration`, `Reveal`, `Dispatch`, `Outcome`, `ExploratorySession`;
- `Artifact`, `RecordedResponse`, `Result`, `Finding`;
- `Replication`, `Retraction`;
- `HoldoutCommit`, `EvalImage`, `CustodianRelease`, `CustodianVerdict`, `CustodianReveal`;
- `DisclosureSeal`;
- `ParamChange`;
- `Decision` (opaque).

The fields will be fixed in v0.2.

## 10. Commitments and preregistration

- **Optional preregistration ships early and quietly (D10):** a "commit my plan" action with no labels or tiers.
- For now every result is exploratory, with no stigma (D9). The exploratory/confirmatory split comes later.
- **Commitments are public by index and bound to a pseudonym (D14, the orchestrator's reading):** the content is hidden, but the existence of a plan is not. A plan never revealed shows as "unreported." Such a plan is not a result, so §15 doesn't apply to it.
- **Confirmatory runs (when enabled):** the seed is `H(beacon ‖ decl_id)`, where the beacon is drawn after the declaration's seal (O3); a hermetic replay is required (D5); held-out evaluation follows §16.

## 11. Runs, recording and hermeticity

- **Record-then-replay (D11, the orchestrator's reading).** Every run goes through a logging fetch proxy in record mode. Each package, model revision (auto-pinned to a content hash), dataset, URL and API response is recorded as a digest. The result is a lockfile the contributor never had to write. Promoting a run means replaying it hermetically against that lockfile.
- **v1 ships record mode only (D5).** Hermetic replay is required only for confirmatory runs.
- **Telemetry** services are allowlisted write-only, and don't count as inputs.
- **External model API responses** are recorded as input artifacts (D12, the orchestrator's reading). Replication reuses them; an optional re-query measures drift.
- **Notebooks** produce `ExploratorySession` records: environment and input/output digests, and no completeness claim.
- **Shadow metric:** the share of runs that would pass a hermetic replay. It feeds the later exploratory/confirmatory split (D9).

## 12. Replication

- **Sampling.** A beacon published after the outcome's seal chooses replication targets at rate `P_rep[class]` (O3).
- **Replayers** are drawn by beacon from a pool, excluding keys visible in the target's lineage (O5). Replications are credited contributions (Q9).
- **G4a:** deterministic work is re-executed and compared by digest, on hardware from a different provider where possible.
- **G4b (experimental):** sampled segment replay from committed intermediate checkpoints, within `P_tol[class]`. This is known to be spoofable within the tolerance (the proof-of-learning literature), and that limit is stated wherever G4b is cited.

## 13. Compute accounting

- Every compute receipt is attributed to a logged dispatch or session.
- A **compute certificate** is published every `P_cert` seals: total metered compute, the attributed sum, and the unaccounted remainder with its explanation.
- The certificate is only as good as provider metering (A-billing).

## 14. Retraction and taint

- `Retraction { target, reason_class, authority }` taints every descendant along lineage edges (§8.2). Taint is exact: a node is flagged if and only if it descends from a retracted node (O4).
- Tainted nodes show "upstream retracted," never as a fault of their author.
- A one-step re-validation runs a node against a replacement upstream.

## 15. Disclosure and embargo

**Principle (D34, D36):** holding results back must never become a slippery slope. Disclosure exists to buy mitigation time, never to suppress.

| ID | Rule | Status |
|---|---|---|
| E1 | **Append immediately, always.** Existence, digest, timestamp, author key and class enter the DAG when the artifact is created. A delay can apply only to content | the CTO |
| E2 | **Every delay has a hard cap enforced by automatic reveal.** Content is sealed with the custody machinery (§16.2), and custodians publish it at the cap. An indefinite delay can't be expressed; no record extends past a class cap (O15) | the CTO |
| E3 | **No priority or commercial class.** Priority is proved by timestamped commitment, not by hiding results | the CTO |
| E4 | **Security disclosure:** notify the affected vendor at once; public after `P_disclosure` | the CTO (D35: 30 days) |
| E5 | **Hazard means staged disclosure.** Immediate disclosure to a vetted recipient set, public at `P_hazard_cap`. The safety panel picks the recipients and the stage, and can't extend past the cap | the CTO |
| E6 | **Conflict bar:** nobody with an interest in a finding (authors, or founders with a financial interest) decides its disclosure. Founders' own work gets no special path | the CTO |
| E7 | Every disclosure decision, its class and its recipient organisations are public at once; aggregate statistics are published | the CTO |

**Safety panel (D37):** the CTO and the CEO for now. Later, aligned people of high repute from outside organisations. Under E2 and E6, the panel can stage disclosure but never suppress it.

## 16. Held-out evaluation: custody and attested evaluation

### 16.1 Goal
The operator keeps owning the compute and runtimes for many benchmarks. It must still be provable that the founders can't help a submission cheat by leaking hidden tests or answer keys (D25). Prior art mostly relies on trusting the organizer (brainstorm, prior-art table). Attested evaluation removes that reliance, under A-tee.

### 16.2 Sealing
- The author's **local** client encrypts the item, hidden tests and answer key.
- It Shamir-splits the key `P_k_cust`-of-`P_n_cust` across the custodians, encrypting each share to one custodian.
- It embeds a canary GUID.
- **The operator never holds a share (D30).** It holds the ciphertext, so reading needs both the operator and `P_k_cust` custodians, or a TEE break.
- A `HoldoutCommit` records the plaintext commitment and the ciphertext digest (G6).

### 16.3 Attested evaluation (D29)
1. A confidential VM (AMD SEV-SNP or Intel TDX; NVIDIA confidential-computing GPUs for open weights) boots an **evaluation image that is public and reproducibly built**. Its measurement is registered as an `EvalImage`.
2. **Custodians' automated services** verify the hardware attestation against approved measurements and send their shares only into the VM. Each logs a `CustodianRelease { holdout_id, measurement, attestation_digest }` (O10). No human is in the loop, so this scales.
3. The harness runs inside. Egress goes through an attested proxy allowlisted to declared model APIs, and each call is logged as an exposure.
4. Hidden tests grade inside the VM. Only a signed score and failure-mode codes leave. Transcripts are encrypted to the custodians' threshold until reveal (D26).
5. At least `P_k_grade` custodians may independently re-check deterministic verdicts (G4a).

**Lease, don't own (D32).** Held-out evaluations run on *leased* cloud confidential VMs. The known memory-interposer attacks need physical access, which the operator then doesn't have.

### 16.4 Exposure tiers (D31)
| Tier | Exposure |
|---|---|
| Private | Never sent to an outside API; open weights run inside the enclave only |
| Semi-private | Exposed to API providers; labelled |
| Public | Revealed |

### 16.5 Exposure ledger
- Each held-out item carries the complete, log-ordered set of parties exposed to it: author, verifier, evaluation images, API providers (O11).
- A result is **clean for provider P** only if no exposure of the item to P comes before the run (O12).
- Any API may be used and exposures are tracked. API calls use the operator's keys, not contributors' own (D27).

### 16.6 Custody defections
| ID | Defection | Mitigation |
|---|---|---|
| XJ | A creator leaks | Conflict rule; canary; a small, logged set of people knows |
| XK | The harness exfiltrates | Attested egress allowlist (A-env) |
| XL | Outputs carry the spec | Scores and failure-mode codes only; transcripts sealed until reveal; `P_qhold` |
| XM | A fake model endpoint | Only the operator's API keys; open weights inside the enclave |
| XN | A custodian is lost | Spare capacity; proactive re-sharing (O14) |
| XO | A TEE break, or vendor or attestation compromise | Leased VMs; the defence in depth of §16.7 |

### 16.7 Defence in depth
- Exposure tiers.
- Freshness and rotation: short secrecy windows, with commit timestamps showing items post-date model cutoffs.
- Statistical leak detection: each submission's public-vs-hidden score gap, plus re-runs after reveal.
- Canaries.
- Held-out material is never stored unencrypted in a public place.

### 16.8 Reveal and bootstrap
- **Reveal:** at `P_reveal`, or on retirement (exposures past `P_exposure_max`, or rotation), the operator publishes the committed ciphertext and custodians publish their shares. Anyone checks the result against the commitment (O13). The item moves to the public split with its exposure history.
- **Thresholds (D28):** the long-term target is 3-of-5. Until there are five custodians, start with whatever external custodians exist (even 1-of-1). The operator never holds a share. Each benchmark's current threshold is published.

## 17. Identity (abstract)

The RPL defines identity abstractly (D8):

```
IdentityProvider {
  attest(key) -> identity_ref          -- private, committed binding
  link(prev_key, new_key)              -- rotation within a scope; standing continues
  sybil_cost: P_sybil                  -- stated assumption (A-id)
}
```

- One live key per (identity, scope). Public records carry only pseudonymous keys.
- Erasure removes the binding; pseudonyms and their records remain.
- Stationhouse's implementation is proposed in `stationhouse-eng-docs` ADR-001: a member identity, interchangeable credentials, and a unique verified GitHub anchor for standing, plus the admission ramp.

## 18. First tenant: FormalVerificationBench (FVBench)

### 18.1 Shape
- **Prove-given-spec first (D16).** Contributors and their coding agents write specs; contributors, the CTO and outside experts contribute answer keys. Specify-then-prove comes later.
- **What experiments vary (D17):** harness and setup (tools, model-checker feedback, search), strategy (single shot, iterative repair, sketch then fill, multi-agent), model (API or fine-tuned), language, budget (`P_budget`).
- **Languages (D18):** Quint, Lean, TLA+; Verus as a stretch goal.
- **Domains (D19):** consensus and protocols, OS and concurrency kernels, smart contracts, ML-infrastructure invariants, cryptographic schemes.

### 18.2 Splits (D20)
- **Public:** sourced items labelled contaminated, with licence and provenance per item.
- **Held-out:** novel items and *mutated classics*, held under §16.

### 18.3 Item acceptance (D21, D22)
- **Two-sided vacuity witnesses:**
  - *property-side*: states Valid must reject, which catches a weakened property;
  - *model-side*: states the model must reach, which catches an over-constrained model.
- An expert-verified answer key.
- Planted-bug items are `P_bug_frac` of each split.

Verification proves Reachable ⊆ Valid. A planted bug is a trace into the difference between the two.

### 18.4 Item format
```
item.toml   system.md   impl/   spec/   properties.md
oracle/{verdict, answer_key/, witness/, vacuity/{property,model}/}   policy.toml
```

### 18.5 Failure-mode taxonomy
| Code | Failure mode |
|---|---|
| F1 | Vacuous spec |
| F2 | Weakened property |
| F3 | Banned tactic or extra axiom |
| F4 | Proof of the wrong statement |
| F5 | Missed planted bug |
| F6 | Spurious counterexample |
| F7 | Budget exhausted |
| F8 | Model mismatch |
| F9 | Tool or harness crash |

### 18.6 Fit with the ledger
- FVBench claims live in G4a: re-checking a proof is the replication.
- Held-out items use attested evaluation.
- Fine-tuned models are checked against held-out lineage (O6).
- **Dogfood (D24):** the RPL's own open building blocks become items (Merkle proofs, commit-reveal, the two-stage seal, Shamir reconstruction).

## 19. Contributor experience

| Friction | Mitigation |
|---|---|
| Network egress (package installs, model-hub pulls, telemetry) | Record mode; auto-pinning; telemetry allowlist; preflight checks |
| External API evals | `RecordedResponse` artifacts |
| Notebooks | `ExploratorySession` |
| Visible failures | No stigma (D9); negative results as a feature; pseudonymity |
| Terabyte-scale inputs | Platform-side chunked hashing with a cache |
| Upstream retractions | "Upstream retracted" wording; one-step re-validation |
| Hidden tests | Debug on given tests, graded on hidden ones (D26) |

## 20. Formal obligations

Quint first (bounded) for protocol behaviour, then Lean (unbounded) for the theorems. Every invariant and theorem gets falsifiable vacuity witnesses.

| ID | Obligation | Where |
|---|---|---|
| O1 | Run-family completeness: a result's reported N equals the dispatches under its declaration up to the result's leaf | Quint → Lean |
| O2 | Ordering: declaration before dispatch before outcome | Quint → Lean |
| O3 | Seed and sample unpredictability: the beacon round comes strictly after the relevant seal | Quint → Lean |
| O4 | Taint closure is exact, both directions | Lean |
| O5 | Replayer independence from the target's lineage keys | Quint |
| O6 | Contamination: no held-out digest among the training inputs' ancestors (declared inputs; hermetic replay closes the gap) | Lean |
| O7 | Holdout queries per identity ≤ `P_qhold` | Quint |
| O8 | Compute conservation: receipts = attributed + published remainder | Lean |
| O9 | No silent drop: every dispatch has an outcome or is visibly overdue past `P_mmd` | Quint |
| O10 | Key release only into an approved attested measurement, each release logged, at least `P_k_cust` of them | Quint |
| O11 | Exposure completeness | Quint → Lean |
| O12 | Clean for P ⇔ no earlier exposure to P | Lean |
| O13 | Reveal matches commitment; any `P_k_cust` shares reconstruct the key; fewer reveal nothing | Lean |
| O14 | Re-sharing keeps the secret and the threshold | Quint → Lean |
| O15 | Bounded disclosure: every delayed reveal happens by `created + cap(class)`; an indefinite delay is unrepresentable | Quint → Lean |

## 21. Residual risks and open questions

**Residual risks (accepted, stated)**
- G4b can be spoofed within the tolerance.
- Creators know their items (XJ).
- API providers see whatever they're sent (§16.5).
- TEE breaks under physical access (mitigated by D32).
- Lineage shape can de-anonymise contributors (Q6).
- Provider metering bounds G5.

**Open questions**
- Q1: licence. Apache-2.0 for code, CC-BY-4.0 for the spec?
- Q3: field-level schema for results and findings (with §9).
- Q4: `P_rep`, the replayer pool, and payment.
- Q6: coarsening the lineage DAG against de-anonymisation.
- Q7: post-quantum signatures.
- Q8: accepting off-platform results as self-reported.
- Q9: credit (citations as edges, credited replication).
- Confirming every *orchestrator's reading* above: D11–D14, D22–D24, D39.

## 22. Decision log

| ID | Decision | By |
|---|---|---|
| D1 | Separate open-source repository; the engine stays private | the CTO |
| D2 | Operator honesty first; contributor defection is the main open design problem | the CTO |
| D3 | Log layer imported only after the engine's proof corpus freezes | the CTO |
| D4 | v1 = G1, G3, G4a, G5, G6; G4b experimental | the CTO |
| D5 | Hermetic runs required only for confirmatory; v1 record mode only | the CTO |
| D6 | Split custody of held-out material | the CTO |
| D7 | Partner condition | the CTO |
| D8 | Abstract identity; platform ADR separate | the CTO |
| D9 | All results exploratory for now; no stigma | the CTO |
| D10 | Optional preregistration ships early and quietly | the CTO |
| D11–D14 | Record-then-replay; recorded API responses; independent seal period; commitments public by index | the orchestrator's reading |
| D16–D19 | FVBench: prove-given-spec first; what experiments vary; languages; domains | the CTO |
| D20–D21 | Public and held-out splits with mutated classics; two-sided vacuity witnesses | the CTO |
| D22–D24 | Acceptance; planted-bug share; dogfood items | the orchestrator's reading |
| D25 | Operator owns compute, provably can't leak (custodian-run evaluation rejected) | the CTO |
| D26 | Hidden tests (debug on given, graded on hidden) | the CTO |
| D27 | Any API, exposures tracked, operator's keys | the CTO |
| D28 | 3-of-5 long-term custody; bootstrap smaller | the CTO |
| D29–D32 | Attested evaluation; operator holds no share; exposure tiers; leased confidential VMs | the CTO |
| D33 | Vendors trusted for secrecy; providers honest but imperfect | the CTO |
| D34–D37 | No indefinite delay; 30-day security disclosure; hazards still published; safety panel | the CTO |
| E1–E7 | Disclosure rules (§15) | the CTO |
| D38 | The DAG is an ontology of open DI research | the CTO |
| D39 | Core kinds plus an extension registry | the orchestrator's reading |

---

## Appendix A: Parameters

| Name | Meaning | Value |
|---|---|---|
| `P_seal` | Ledger seal period | TBD (minutes) |
| `P_mmd` | Maximum merge delay | TBD |
| `P_param_delay` | Seals before a parameter change takes effect | TBD |
| `P_censor_tol` | Censorship incidents before a §7.5 trigger | TBD |
| `P_k_wit` / `P_n_wit` | Witness threshold | TBD (the engine uses 4-of-5); bootstrap 1 external |
| `P_rep[class]` | Replication sampling rate | TBD |
| `P_tol[class]` | Replication tolerance (exact for G4a) | TBD, measured |
| `P_cert` | Seals per compute certificate | TBD |
| `P_k_cust` / `P_n_cust` | Custody threshold | 3-of-5 target (D28); bootstrap smaller |
| `P_k_grade` | Custodians re-checking each held-out verdict | TBD |
| `P_qhold` | Held-out queries per identity per period | TBD |
| `P_reveal` | Held-out reveal schedule | TBD |
| `P_exposure_max` | Exposures before retirement | TBD |
| `P_release_sla` | Custodian release response time | TBD |
| `P_disclosure` | Security disclosure deadline | **30 days** (D35) |
| `P_hazard_cap` | Hard cap on staged hazard disclosure | TBD |
| `P_bug_frac` | Planted-bug share per split | 0.2–0.3 (the orchestrator's reading) |
| `P_budget` | FVBench budget tiers | TBD |
| `P_sybil` | Stated Sybil cost | from ADR-001 |

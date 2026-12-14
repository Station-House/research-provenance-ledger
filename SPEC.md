# Research Provenance Ledger: design specification

**Version 0.3.10 (a patch on v0.3.9, tag `spec-v0.3.9`, extending the frozen v0.3.1) · 2026-12-14 · the CTO, with Claude (the orchestrator)**

**v0.3.10** (D71–D73, Appendix M) brings the spec up to the first deployment, live since 2026-12-11, and to what was built since v0.3.9. The log is started by an operator-only `POST /init` that appends nothing but the genesis (§7.9, *the orchestrator's reading*). §7.9.1 records the first deployment (D71): the region `wnam` (the CTO, 2026-12-10), the zone's Skip rule for the log's hostnames and the mirror's push token, a fine-grained token of the CTO's own account until a GitHub App replaces it (both the CTO's, 2026-12-11), and the committed genesis. The sequencer gains an external-genesis mode, so that another tenant's log, the consensus engine's, runs on the same code under its own binding and keys (D72, built at the CTO's request; its rules are *the orchestrator's reading*); an RPL genesis still forbids the unattested phase. The operator is paged in three independent ways (D73, §7.9.2): a Tail Worker inside Cloudflare and a freshness check on GitHub (the CTO, 2026-12-10), and an outside heartbeat on Healthchecks.io, which the CTO chose on 2026-12-14, keeping the freshness check alongside it; their thresholds are *the orchestrator's reading* (Appendix A). §21 states the new residuals.

**v0.3.9** (D67–D70, Appendix L) records the CTO's rulings of 2026-12-10. The CTO confirmed five of v0.3.8's readings: the protected mirror branch, the HMAC on the publisher Worker's state, the new Appendix A limits, the issuing-CA pinning of timestamp authorities (including the rule on the issuer's EKU, D66) and the §21 residual of a compromised issuing CA. The RPL records four interaction models: results of experiments run on the platform, non-experiment contributions, experiments contributors ran on their own hardware, and curated public science from aligned open-science labs; this replaces the non-goal that excluded off-platform research (D67). A curator may also record closed labs' published work, as long as doing so creates no licensing or legal exposure for the platform, because records in the log can't be expunged (D67); *the orchestrator's reading* of that condition is that nothing goes into the log that could ever have to be removed, a constraint on the §9 schema, which gets a legal review before the records layer ships. Every result carries a trust tier, at least self-reported, platform-recorded or replicated, and the tier is part of the record envelope from the start (D68). The first deployment is the log substrate only, with the records layer in later versions; until then no record entries are appended (D69). Post-genesis `ParamChange` is a near-term build, after the records layer, because an authority can move to a new issuing CA at any time (*the orchestrator's reading*, §7.9). The CTO approved the production genesis, recorded in §7.8.1; the log isn't deployed yet (D70).

**v0.3.8** (D62–D66, Appendix K) brings the spec up to what was built after v0.3.7, and records the CTO's rulings of 2026-12-10. A seal scan can resume from its saved progress, reading only new entries, with exactly the verdicts of a scan from index 0 (D62). The sequencer signs with whichever genesis log key its secret holds and checks everything it reads back against every genesis key, so a failover to the standby key needs only the secret changed and a restart (D63). The seal publisher Worker proves the GitHub mirror's history before every run, authenticates its saved state, and audits that state from index 0 in bounded steps (D64). The CTO set the production log's origin, `rpl.stationhouse.ai/log`, and generated both log keys offline (D65). The CTO ruled that timestamp-authority pinning follows accepted best practice; the orchestrator's reading of that practice pins each authority by its issuing CA, in genesis format 3 (D66, amending D56; confirmed by the CTO, 2026-12-10). Of v0.3.8's readings, the CTO confirmed (2026-12-10, v0.3.9) the protected mirror branch (carried from v0.3.7), the HMAC on the Worker's state, the new Appendix A limits, the issuing-CA pinning rule (including the rule on the issuer's EKU), and the §21 residual of a compromised issuing CA. The rest of D62–D64 is still *the orchestrator's reading*, awaiting the CTO's confirmation.

**v0.3.7** (D59–D61, Appendix J) records the CTO's confirmation of D59 and D60 and the first deployment's choices (D61). The log key is a Cloudflare Worker secret, with an encrypted offline backup the CTO holds and a standby key pinned at genesis. The genesis pins all six compliant timestamp authorities with `P_k_tsa = 3`, and `P_clock_skew` is 2 s. The sequencer batches every 5 s and the publisher seals every 10 minutes, with `P_seal_max` 15 minutes and `P_mmd` 60 minutes. The checkpoint mirror is a public GitHub repository, and the seal publisher runs as a Cloudflare Cron Trigger Worker.

**v0.3.6** (D60, Appendix I) comes from building the seal publisher (`crates/rpl-publisher` 0.1.0, `crates/rpl-log-worker` 0.3.0, `crates/rpl-tlog` 0.4.2). If a seal record is lost after the sequencer's floor moved and the log then goes idle, every seal is refused and receipted entries would pass `P_mmd` unsealed. The floor rule stays strict; instead the operator appends one **seal nudge**, an ordinary entry, and seals past it in the same run. A mirror's separate head copy is kept byte-identical to its largest immutable checkpoint, and a foreign copy is a safety alarm (D60, confirmed by the CTO, 2026-12-10).

**v0.3.5** (D59, Appendix H) comes from building seal records (`crates/rpl-tlog` 0.4.1, `crates/rpl-log-worker` 0.2.0) and proving O23 in Lean. Only the operator's seal request can append a seal record: every other append path refuses entries beginning with its prefix, so nobody can replay or tamper with a record to fake operator misbehaviour. The sequencer keeps a durable **seal floor** so sizes strictly increase. Every structural defect under the log's kind-3 signature raises an alarm, but tokens that merely fail to verify don't. A seal's times come only from the record that counts (D59, confirmed by the CTO, 2026-12-10).

**v0.3.4** (D55–D58, Appendix G) comes from building the timestamp-authority verifier (`crates/rpl-tsa`). `P_tsa_list` holds at most one authority per organisation (D55). An authority may be pinned by up to four certificates, counted once, so certificate rotation needs no parameter change (D56; amended in v0.3.8 to issuing-CA pins, D66). A seal's time in the timestamp-authority phase comes only from the tokens in its **seal record**, a single log entry the sequencer signs (D57), and `P_clock_skew` covers the authorities' stated accuracy (D58).

**v0.3.3** (D53–D54, Appendix F) comes from building the sequencer. The log runs in two tiers: the sequencer closes a batch every `P_batch` (seconds), signing a checkpoint and a receipt batch, while a **seal** is the checkpoint taken every `P_seal`, attested and mirrored. Only seals count for time, liveness and verification (D53). An overdue receipt is judged on a seal's median attestation time `T_ckpt` (D54). The genesis entry's encoding is now specified (§7.8).

**v0.3.2** (D46–D52, Appendix E) comes from the first formal models. A-log is proved: the log model and its unbounded Lean proofs are in this repository (O26), and O27 bridges them to real RFC 6962 (RFC 9162 §2.1) Merkle proofs, including checkpoints a dishonest sequencer signs over arbitrary roots. The beacon check reads the latest attestation time, and before partner witnesses exist, checkpoint time comes from public RFC 3161 timestamp authorities, so deployment doesn't wait on witness agreements. Signatures move to post-quantum algorithms (D51), and drand's curve exposure is stated (D52).

**Frozen by the CTO on 2026-12-05.** Changes from here on come through formal-model and implementation findings, as patch versions. v0.1 had a cross-model review (Neon, `docs/reviews/gemini-spec-v0.1.md`), v0.2 and v0.3 had confirmation rounds (`docs/reviews/gemini-spec-v0.2-confirm.md`, `docs/reviews/gemini-spec-v0.3-confirm.md`), and v0.3.2–v0.3.10 had review and confirmation rounds (`docs/reviews/spec-v0.3.2/` through `docs/reviews/spec-v0.3.10/`). Appendices B–M map each round's changes. It comes from the design brainstorm in `docs/brainstorm.html`, which keeps the decision history and diagrams. Where the two disagree, this document wins.

**Conventions**
- Rulings marked *the CTO* are decided. New proposals are marked *the orchestrator's reading* until confirmed.
- IDs: `D` decision, `G` guarantee, `A` assumption, `X` defection, `E` disclosure rule, `O` formal obligation, `P_` parameter.
- Every number this design introduces is a named parameter in Appendix A. **Hard bounds** are constants that no `ParamChange` can cross (§7.5).
- **Time** always means a **seal's** checkpoint time `T_ckpt`, latest attestation time `T_late` (both §7.2), or drand round time — never a time an operator wrote into a record (a receipt's `sequenced_at` only fixes its own `merge_deadline`). Whole-second timestamps round in the safe direction: an upper bound on existence time uses `t + 1 s` (so O3's lower bound is `round_time(r) ≥ T_late + 1 s + P_clock_skew`, *the orchestrator's reading*, matching `crates/rpl-tlog`), and a lower bound on seal attestation time uses `t − 1 s` (so O9a's accusation bound is `T_ckpt − 1 s > merge_deadline + P_clock_skew`, D54).
- **Edges point from child to parent** (`model —trained_on→ dataset`). "Descendant of X" means "reaches X by following lineage edges."
- Sections marked **[stub]** wait on outside work and say what they wait on.

---

## 1. Summary

The Research Provenance Ledger (RPL) is a public, append-only, witnessed **transparency log** of research process facts for an open DI (digital intelligence) research lab:
- what was planned and what ran;
- what it consumed and what it produced;
- what it was built from, and what supports or refutes what.

It records work run on the platform and work done elsewhere: contributions to the platform, experiments contributors ran on their own hardware, and curated public science, from aligned open-science labs and, where it creates no licensing or legal exposure, closed labs' published work (D67). Every result carries a trust tier that says how much the log can vouch for (D68).

It is modelled on Certificate Transparency, not on a blockchain. The log carries small structured records and content digests. Content itself lives off the log, in content-addressed storage (§7.1).

The RPL guarantees **process integrity**: nobody, the operator included, can forge process facts after the fact. Defection becomes either detectable or self-disclosing. It does **not** decide whether research is good; that stays a human and DI judgement made elsewhere (for Stationhouse, by its consensus engine).

Every guarantee states a bound or a detection probability under named assumptions. The design principle: don't ask "will they defect?" but "what's the biggest defection they could get away with, and how bad would it be?"

## 2. Goals and non-goals

**Goals**
1. **Operator honesty (first priority, D2).** The operator can't rewrite, backdate, fork or silently drop records. It can't read hidden tests or answer keys. It can't suppress or indefinitely delay disclosure.
2. **Contributor integrity (main open design problem, D2).** Fabrication, selective reporting, outcome switching, leakage and collusion are detectable or self-disclosing.
3. **Lineage.** The DAG is an ontology of the state of open DI research (D38), with lineage edges that support retraction, taint and contamination checks. It covers the four interaction models of §9 (D67), on the platform and off it.
4. **Held-out evaluation the operator can't leak** (D25, D29), at the scale of many benchmarks, with **no per-item human work for custodians** (D40).
5. **Low friction.** Record by default; require only where a guarantee is claimed (D5, D9, D11).
6. **Open and checkable.** Code and formalism are open source here (D1, D15). Anyone can verify.

**Non-goals**
- Judging research quality or value.
- Vouching for how work done off the platform was run. Experiments contributors ran on their own hardware and curated public science are recorded (D67), but for an author's off-platform work the log proves only who claimed what and when (it stays self-reported until replication upgrades it), and for curated public science only what the curator recorded and when: not that the work ran as described, nor that the originating lab endorsed the record (D68, §5, §21).
- Recording anything that creates licensing or legal exposure for the platform. A curator may record closed labs' published work, as long as doing so creates no licensing or legal exposure for the platform, because records in the log can't be expunged (D67, the CTO, 2026-12-10). *The orchestrator's reading* of that condition, for every record: nothing goes into the log that could ever have to be removed (§9).
- Correctness of re-executed GPU training runs, beyond the experimental tier G4b (D4).
- Replicated BFT consensus (triggers in §7.7).

## 3. Actors and roles

| Actor | Role |
|---|---|
| **Operator** | Stationhouse. Runs the sequencer, runners, identity provider and storage; leases compute; owns model-API accounts (D27) |
| **Contributor** | Human or DI researcher with a pseudonymous key per scope (§17) |
| **Replayer** | Re-executes sampled work (§12). Beacon-drawn and independent of the target's lineage |
| **Witness** | Independent partner. Cosigns a checkpoint, with its own timestamp, only if the checkpoint extends what it last saw; publishes cosigned checkpoints to a mirror (§7.3–7.4). Sees only hashes. Fully automated |
| **Custodian** | Independent partner. Holds one key share; runs an **automated** service that releases its share only into approved attested environments, or at reveal (§16). Stores no ciphertext. No human acts per item |
| **Verifier** | Expert who checks a held-out item's answer key (§18) |
| **Safety panel** | Stages hazard disclosure within hard caps; can't suppress (§15) |
| **Reader** | Anyone. The guarantees exist for readers |

**Partner condition (D7):** witnesses and custodians must have no incentive to help the operator defect, must be provably trustworthy institutions (universities, nonprofits, and the like), must publish conflict-of-interest declarations, and must never compete on or contribute to material they hold keys for. One institution may hold both roles; the roles count separately.

**Partner labour (D40):** witness and custodian duties are run by software. Humans act only to join, leave, rotate keys, and approve or revoke evaluation images (§16.3). They never act per item, per run or per reveal.

## 4. Threat model

| Actor | Modelled as | Bound |
|---|---|---|
| Operator | Adversarial for integrity, secrecy and suppression | — |
| Witnesses | Byzantine up to `f_wit` | `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`: the first term for non-equivocation, the second for median `T_ckpt` (§7.2); `T_late` (O3 lower bound) tolerates `f_wit < P_k_wit`. Liveness needs at most `P_n_wit − P_k_wit` unavailable (§7.4) |
| Timestamp authorities (TSA phase, D48) | Byzantine up to `f_tsa` | `2·f_tsa < P_k_tsa` for median `T_ckpt`; `f_tsa < P_k_tsa` for `T_late` (§7.2). Liveness needs at least `P_k_tsa` live. They do not check log consistency |
| Custodians | Byzantine up to `P_k_cust − 1` for secrecy | Availability needs at least `P_k_cust` reachable at reveal (A-custody-liveness) |
| Identity provider | **Run by the operator**, so the operator can mint identities | Per-identity budgets bind contributors only; security-relevant budgets are global (D44) |
| Silicon vendors, compute providers | **Honest but imperfect** (D33): trusted for secrecy, never adversaries; results may be nondeterministic | — |
| Model-API providers | Honest but exposed: every call sends content to them, and the account owner can read what was sent | — |

### 4.1 Contributor defections

| ID | Defection | Lever | Residual |
|---|---|---|---|
| XA | Fabrication through code (hardcoded scores, wrong evaluation) | Code and digest public for every result | Review (outside the RPL) |
| XB | Selective reporting (best of N) | **Live** run-family count, including failed and overdue runs (O1); the author's unrevealed and unrun plans against the same target are shown with every result (§10) | XB′ |
| XB′ | Search off-platform, "confirm" once on-platform | Beacon seeds drawn **after an irrevocable dispatch request** (O3) + sealed holdouts (§16) | Adaptive overfitting, bounded by `P_qhold` and `P_qhold_global` |
| XC | Outcome switching / HARKing | Metric committed before dispatch; a dispatched plan must be revealed (O21); mismatches labelled (O17) | — |
| XD | Leakage / contamination | Contamination check over lineage (O6) | Undeclared inputs, closed by hermetic replay |
| XE | Sybils and collusion | Beacon-drawn replayers outside the target's lineage, closed over key rotation (O5) | Identity strength (A-id) |
| XF | Priority theft and front-running | Timestamped commitments (ordered by first seal, with `leaf_index` breaking same-seal ties, confirmed by the CTO, 2026-12-10, D58) | **The operator can front-run before issuing a receipt** on unpreregistered submissions, and can still land a copy in the **same seal** (same `T_ckpt`, higher `leaf_index`) during the unsealed window before the next seal. Mitigation: optional preregistration — **revealed only after the commitment is in a mirrored seal**, not merely a receipt or batch checkpoint — or outside timestamping before submission |
| XG | Poisoned artifacts | Retraction taints descendants (O4) | Detection |
| XH | Compute misuse | Declared workload vs. receipts (G5) | Misuse that looks like the declared workload |
| XI | Gaming formal verification | Pinned reference, configs and bounds; independent kernel check; axiom whitelist; trace-based vacuity witnesses (§18) | Correctness of the reference spec |

Custody-specific defections XJ–XQ are in §16.8.

## 5. Guarantees

All cryptographic guarantees also rest on A-hash, A-sig and A-clock.

| Tier | Guarantee | Strength | Rests on | v1 (D4) |
|---|---|---|---|---|
| G1 | No undetected rewrite, backdating or split view | cryptographic | A-log (theorem O26 + O27: A-mirror, A-witness); bootstrap residuals under D48/D49 (§7.2–7.4, §21) | in |
| G2 | The RPL carries an external engine's decisions as opaque records with G1 and G6 integrity. **Replayability holds only for parties with access to that engine** | integrity only, here | engine (external) | referenced |
| G3 | Plans and lineage are committed before results; dispatched plans are revealed; abandoned plans are visible | cryptographic + ordering | A-log (theorem O26 + O27: A-mirror, A-witness), A-beacon (in TSA phase, O3 binds contributors only; §7.2, §21) | in |
| G4a | Deterministic work is re-verified **exactly per checked item**. Items are checked at rate `P_rep[class]`, so detection probability per fabricated item is `P_rep[class]`. FVBench proof checks use `P_rep[proof] = 1` | exact per item; sampled overall | A-checker, A-beacon, A-id, hermeticity | in. v1 scope: Lean kernel and pinned TLC. SMT-based checkers follow §12.4 |
| G4b | GPU work re-executed within tolerance | statistical; adversarially weak | A-provider, `P_tol[class]` | **experimental** |
| G5 | Every compute unit on **audited accounts** is traced to a logged dispatch; the unaccounted share is flagged above `P_unaccounted_max` | bounded | A-billing | in |
| G6 | Committed material provably existed, unchanged, at its first seal's time `T_ckpt` | cryptographic | A-log (theorem O26 + O27: A-mirror, A-witness), A-clock (bootstrap residuals under D48/D49: §7.2–7.4, §21) | in |

**Trust tiers (D68).** Every result carries a trust tier, at least (in ascending order) *self-reported*, *platform-recorded* or *replicated* (§9). G1 and G6 hold for every record whatever its tier. For a **self-reported** result (declared by its author, such as an experiment run on the contributor's own hardware, D67) that is all the log gives: it proves who claimed what and when, not that the work ran as described. Likewise, for **curated public science** (D67), G1 and G6 prove only what the curator recorded and when: neither how the originating lab ran the work nor that the lab authored or endorsed the record (its tier and the curator's rules are future work, §9). A *platform-recorded* result was run through the platform's recording (§11), and a *replicated* one was confirmed under §12; replication upgrades a self-reported result. Higher tiers carry more weight in the platform's consensus and reputation systems.

### 5.1 Operator honesty statement

Once partner witnesses and independent mirrors are active (bootstrap exceptions during the timestamp-authority and operator-hosted-mirror phases are stated in §7.2–7.4 and §21; the operator multi-fork residual on O3 in the timestamp-authority phase is accepted as a residual by the CTO (2026-12-09, D50)):

**The operator can't do these things without being detected:**
- rewrite or backdate a record (G1, with witness or TSA timestamps);
- show different readers different histories (G1);
- drop an outcome after a receipt (O9a);
- change parameters retroactively, past hard bounds, or without cosignatures (§7.5);
- choose seeds or replication samples after seeing results (O3);
- **read hidden tests or answer keys** (§16: no-egress Grade environment);
- block or delay disclosure past its cap (§15: published ciphertext, automatic reveal);
- release held-out keys without a logged record (§16.4: log before release).

**The operator can still do these things, with mitigations:**
- refuse a submission before issuing a receipt (detectable only operationally; a §7.7 trigger);
- front-run unpreregistered submissions before issuing a receipt, or land a copy in the same seal before the next `P_seal` tick (XF; preregistered commitments must wait for a mirrored seal before reveal);
- leave a dispatch unrun (visibly overdue, O9b);
- choose which submissions to run (every dispatch is logged; completeness binds the operator too);
- **read problem prompts sent to model APIs on the semi-private tier**, since it owns the API accounts (D41). Never hidden tests or answer keys;
- mint identities (bounded by global budgets, D44);
- be the only sequencer until witnesses exist.

## 6. Assumptions register

An unknown unknown should surface as a violated assumption.

| ID | Assumption | Used by |
|---|---|---|
| A-log | The log is append-only and doesn't equivocate. **Proved (D46):** the log model's invariants hold on every reachable state (O26, `spec/quint/log.qnt`, `lean/ProvenanceLedger/Log.lean`), given A-hash, A-sig, A-mirror and A-witness; O27 (`lean/ProvenanceLedger/Merkle.lean`) bridges the model's ideal root to RFC 6962 (RFC 9162 §2.1) proofs. Not covered: availability (a sequencer can sign a root nobody can open) | G1, G3, G6, §15, §16 |
| A-mirror | Mirrors are operated by witnesses or other independent parties; the operator has no admin or rewrite rights. Relaxed to an operator-hosted checkpoint mirror before partners as a residual (D49, §7.3, §21; never applies to A-storage) | G1, A-log (O26), §16 |
| A-witness | Fewer than `min(2·P_k_wit − P_n_wit, P_k_wit / 2)` witnesses collude (`T_late` needs only `f_wit < P_k_wit`); at least `P_k_wit` are live; honest witnesses' clocks are within `P_clock_skew` of true time. Absent in the timestamp-authority phase (D48; time comes from A-tsa) | G1, A-log (O26), A-clock, O3 (lower bound needs only `f_wit < P_k_wit`), O9a, O9b, O10, O15, O21, O23, §16 |
| A-clock | A seal's checkpoint time `T_ckpt` (§7.2) is within `P_clock_skew` (+ 1 s whole-second truncation) of true attestation time, and `T_late + 1 s + P_clock_skew` strictly upper-bounds existence time; derived via O23 from A-witness (or A-tsa in the timestamp-authority phase) | G6, O3, O9a, O9b, O15, O21, every deadline |
| A-tsa | Before partner witnesses (§7.2): the authorities in `P_tsa_list` are run by distinct organisations (D55), and fewer than `P_k_tsa / 2` of them issue a wrong time (`2·f_tsa < P_k_tsa` for median `T_ckpt`, O23; `T_late` holds under the weaker `f_tsa < P_k_tsa`); at least `P_k_tsa` are live; honest authorities' clocks, including their stated accuracy, are within `P_clock_skew` of true time (D58) and their RSA-3072+ or P-384 keys, both the signing certificates' and their pinned issuing CAs' (D66), are unforgeable (tokens are logged in the composite-signed log; §7.2, §21, D51) | A-clock, G6, O3 (against contributors only; see §7.2, §21), O9a, O9b, O15, O21, every deadline during the timestamp-authority phase |
| A-beacon | drand round *r* is unpredictable before its scheduled time. drand signs with BLS12-381, a pairing-friendly curve near 256 bits, the class the December 2026 advisories put in doubt; no break of BLS12-381 or drand is published, so drand stays, with this exposure stated as a residual (D52) | G3, O3, §12 |
| A-hash, A-sig | SHA-256 is collision-resistant; signatures are unforgeable. Signatures are post-quantum (D51): the log's own key (checkpoints, receipts and seal records, D57) is a composite of ML-DSA-87 and SLH-DSA, and a forger must break both; witnesses cosign with C2SP ML-DSA-44 (`subtree/v1`) or the same composite; Ed25519 counts for nothing; RFC 3161 timestamp authorities remain classical RSA-3072+ or P-384, logged (A-tsa, §7.2, §21) | all |
| A-id | The identity provider is **operator-run**. Its stated Sybil cost `P_sybil` binds contributors, not the operator. Security-relevant budgets don't depend on it (D44) | XE, `P_qhold`, O5 |
| A-billing | Provider billing records are authentic (provider-signed exports, or independent read access) and complete *for the audited accounts* | G5 |
| A-provider | Silicon vendors and compute providers are honest but imperfect (D33) | G4b, §16 |
| A-tee | Joint CPU-TEE and GPU confidential-computing isolation and attestation hold against parties without physical access | §16 |
| A-eval-image | An approved evaluation image (guest kernel, sandbox, proxy, grader) has no exploitable flaw. Revocation (§16.3) bounds the damage once a flaw is found | §16 |
| A-env | An attested environment enforces its egress policy | XK, §16 |
| A-custody | Fewer than `P_k_cust` custodians collude | §15, §16 |
| A-custody-liveness | At least `P_k_cust` custodians are reachable and not legally compelled to withhold at reveal | E2, O13, O15 |
| A-storage | Published ciphertext stays retrievable from at least one independent content-addressed mirror | E2, §16.2 |
| A-sealer-rand | Sealing clients use cryptographically secure randomness (keys, Shamir polynomials, salts) | O13 |
| A-proxy | Sandbox network isolation routes all egress through the recording proxy | §11, XD |
| A-checker | The pinned checkers (Lean kernel, `lean4checker`, TLC; Apalache and Verus under §12.4) are sound | G4a, §18 |
| A-zdr | API providers honour no-training / zero-retention terms. It strengthens "clean"; it isn't a gate (D27) | §16.6 |

## 7. Log substrate

### 7.1 Sequencer, records and content
- A C2SP `tlog-tiles` Merkle log with `signed-note` / `tlog-checkpoint` checkpoints, in two tiers (D53):
  - **Batches.** The sequencer closes a batch every `P_batch` (seconds). For each batch it signs a checkpoint over the new tree and one receipt batch (below), so a submitter's receipt comes back within seconds. A batch checkpoint carries no attestation; clients don't treat it as verified, no guarantee reads its time, and it never counts toward log liveness. Until a covering seal is attested and mirrored, witnesses cannot prevent the operator from rewriting or forking an unsealed batch checkpoint (though dropping a receipted entry triggers O9a, and any two inconsistent log-signed checkpoints — batch or seal — remain self-verifying proof of equivocation under A-sig and O27).
  - **Seals.** Every `P_seal` (D13) the operator takes the latest batch checkpoint as a **seal**: in the witnessed phase it collects witness cosignatures (§7.2) and publishes the attested seal to the checkpoint mirror (§7.3); in the timestamp-authority phase it fetches the seal's tokens and has the sequencer append the seal record (§7.2, D57), then mirrors a checkpoint that covers it. The publisher mirrors a checkpoint only if it extends the mirror's head (and `S`, for a new seal) and a contiguous scan from the genesis (or resumed from the publisher's own saved scan state, with the same verdicts, D62, *the orchestrator's reading*) raises no alarm and counts the seal record (§7.2; for a new seal, matching `S` and the tokens sent); after an interruption it catches the mirror up on its next run. A tile that doesn't authenticate against the log's signed checkpoint is a read fault: nothing is mirrored, the next run fetches it again, and it is never taken as evidence of a fork (only tiles authenticated against the newer checkpoint that show another root at the older size are; `rpl-tlog` 0.4.3, `rpl-publisher` 0.1.1, *the orchestrator's reading*). If a seal is refused at the sequencer's seal floor (a `409` carrying `rpl-seal-floor: <floor>` with `size(S) ≤ floor`), the publisher re-reads the log's checkpoint and first proves it extends `S` (stopping on a rollback or fork without nudging); if the log is still at or below the floor, it posts one seal nudge (§7.2, D60) and waits (bounded) for a checkpoint past the floor; either way it verifies that the new checkpoint extends `S` and the mirror's head, fetches fresh tokens, and completes the seal and the mirror in the same run, at most once per run (a second floor refusal stops the run): only `P_seal_max < P_mmd` is required, so waiting a further `P_seal` could pass the entries' merge deadlines. Only seals count: for `T_ckpt` and `T_late`, for `P_mmd` and O9a, for counting periods in seals (`P_param_delay`, `P_cert`), and for the verifier's notion of a verified checkpoint. A seal is a batch checkpoint, so consistency between seals is ordinary checkpoint consistency.
- **Signatures (D51):** the log signs checkpoints, receipts and seal records (D57) with a composite key: ML-DSA-87 and SLH-DSA, both of which must verify, carried in signed notes under an application-defined signature type (`0xff` plus a long identifier, as C2SP `signed-note` reserves it). It is the same construction as the consensus engine's, so both logs share one verifier. Receipts are signed once per sequencing batch, over a Merkle root of the batch's receipts (each entry's receipt carries a Merkle inclusion proof into that batch root), which keeps the slower SLH-DSA signing off each entry's path. Every key and signature is tagged with its algorithm, so a later change of algorithm needs no format change. **Key custody (D61):** in the first deployment the log key is a secret of the sequencer's Cloudflare Worker, with an encrypted offline backup held by the CTO and a second, standby key pinned in the genesis key list whose private half stays offline, so the log can keep signing under the standby key if the active key is lost without being exposed (the Worker secret and the offline backup both lost or unrecoverable), without a new genesis. The CTO generated both keys, active and standby, offline with `rpl-ops` (tag `ops-v0.1.2`), keeps age-encrypted backups of them, and handed over only the public keys (D65). **Failover (D63, *the orchestrator's reading*):** the sequencer signs with whichever genesis log key its secret holds, and checks everything it reads back (its stored checkpoints, receipt batches already written, and the trusted head of a seal request) against every genesis key, failing closed when its stored checkpoint copies don't all name the same single genesis key; so a failover to the standby key needs only the secret changed and a restart, and checkpoints, receipts and seal records of both keys keep verifying. Genesis log keys must be of algorithm code 1, the only code the sequencer signs with (`rpl-ops genesis` and the sequencer's build refuse any other, so a standby key can't turn out unusable at failover). A crash in the first round after a failover stalls the sequencer until the operator's runbook recovers it (§21). Every key pinned at genesis verifies checkpoints, receipts and seal records indefinitely (`crates/rpl-tlog`), and a pinned key can't yet be removed after genesis, so recovering from a compromised key, active or standby, still needs a new log (§21). (A Cloudflare account takeover is a compromise of the active key, not a loss.)
- **Content lives off the log:** records carry metadata and salted content digests; payloads live in content-addressed storage. Off-log content can be taken down (erasure, legal) without breaking log consistency. The digest and the fact that it existed remain.
- **Salting:** every commitment is `H(content ‖ metadata ‖ salt)` with a high-entropy salt sealed or kept alongside the content, so low-entropy content can't be brute-forced from its digest.
- Signed inclusion receipts with maximum merge delay `P_mmd`: a receipt binds the entry's leaf index and leaf hash, the batch's sequencing time `sequenced_at`, and the deadline `merge_deadline` by which the record must be in a mirrored seal. Submitters must verify at issuance that `merge_deadline ≤ sequenced_at + P_mmd` and `|sequenced_at − now| ≤ P_clock_skew` (matching `Receipt::check_terms`), rejecting a receipt that fails (treated as refusal before receipt). Censorship or replacement after a receipt is an attributable fault (O9a). **An overdue receipt is judged on a seal's median attestation time `T_ckpt`** (§7.2, D54): a mirrored seal that doesn't include the record is a third-party-verifiable censorship proof when `T_ckpt − 1 s > merge_deadline + P_clock_skew`, or immediately, even before `merge_deadline`, if the mirrored seal already has `size > leaf_index` with a different entry at `leaf_index` (by O27, no consistent extension can restore it). While `2·f_wit < P_k_wit` (or `2·f_tsa < P_k_tsa`), `T_ckpt` lies between honest attestation times (O23), so faulty attesters can cause neither a false accusation nor a suppressed one (§7.2). When no mirrored seal includes the record and either no seal exists yet or the latest mirrored seal doesn't cross the deadline (stalled sealing or mirroring), the relying party alarms locally once its own clock is past `merge_deadline + P_clock_skew`.
- **Import (D3, done in v0.3.2, D46):** the log model, its non-equivocation proofs, the Merkle bridge and the time-accuracy proof are in `spec/quint/log.qnt` and `lean/` (O23, O26, O27); the verifier is `crates/rpl-tlog`, built on Cloudflare Azul's C2SP crates (tile reading, post-quantum composite and `subtree/v1` verification and per-batch receipts in v0.3, genesis format 2 (D56) and the median `T_ckpt` with `receipt_status` on it (D54) in v0.4.0, seal records and scanning (D57, D59) in v0.4.1, seal nudge and floor-header names (D60) in v0.4.2, tampered tiles reported as read faults rather than forks in v0.4.3, resumable seal scans (D62) in v0.5.0, and genesis format 3 with issuing-CA pins (D66) in v0.6.0); RFC 3161 token verification is `crates/rpl-tsa` (v0.1.0; issuing-CA pins in v0.1.2, D66); the sequencer is `crates/rpl-log-worker` v0.5.0, with `POST /seal`, the seal nudge (D60), the prefix refusals, any number of genesis log keys with failover (D63, from v0.4.0; v0.3.0 accepted a genesis with exactly one log key and verified only the active key's checkpoints, a limit lifted in v0.3.8), tokens verified under the genesis's pin kind (D66, v0.4.1), `POST /init` (v0.4.2, §7.9), the deployed environments' configuration (v0.4.3, the version deployed, D71) and an external-genesis mode for another tenant's log (v0.5.0, D72); the seal publisher's host-agnostic core is `crates/rpl-publisher` v0.2.2 (resumed scans, D62; the rolling audit and the authenticated Worker state, D64; tokens verified under the genesis's pin kind, D66), and the Cloudflare Cron Trigger Worker that runs it, mirroring to a public GitHub repository (D61), is `crates/rpl-publisher-worker` v0.2.0 (D64, built on `rpl-tlog` 0.6.0; deployed as v0.1.1 on 2026-12-11, and as v0.2.0, with the outside heartbeat, D73, on 2026-12-14); the alert Tail Worker is `crates/rpl-alert-worker` v0.1.0 and the freshness check `tools/rpl-freshness` (D73); the operator tool `crates/rpl-ops` builds the genesis (format 3 from v0.2.0, with `ca_pins`, D66) and re-signs a published checkpoint for the failover runbook (`resign-checkpoint`, v0.1.2, D63); reserved composite witness cosignatures and post-genesis `ParamChange` follow. The tlog Rust is built here; the consensus engine depends on it.

### 7.2 Time
- Witnesses cosign with post-quantum cosignatures carrying whole-second timestamps — C2SP `subtree/v1` (ML-DSA-44) or the log's composite (D51; Ed25519 `cosignature/v1` counts for nothing) — and refuse checkpoints whose claimed time is outside `P_clock_skew` of their own clock.
- **Attestations.** A seal's time attestations are its witnesses' post-quantum cosignature timestamps — C2SP `subtree/v1` (ML-DSA-44) or the log's composite (each witness counted at most once; Ed25519 `cosignature/v1` cosignatures are ignored and count neither toward `P_k_wit` nor toward `T_ckpt` or `T_late`, D51). **Before partner witnesses exist** (the timestamp-authority phase, D48), they are RFC 3161 timestamp tokens over the SHA-256 hash of the canonical checkpoint text (`<origin>\n<size>\n<base64(root)>\n`), from at least `P_k_tsa` **distinct** authorities in `P_tsa_list` (each counted at most once, by name, A-tsa; each signing with RSA-3072 or larger, or P-384, D51; each run by a **different organisation**, D55). Every seal's TSA tokens are appended to the composite-signed log, so a token forged after a classical-key break contradicts the logged one (§21, D51). **Only the seal record counts (D57):** in the timestamp-authority phase, after taking a seal `S` the operator fetches its tokens and hands them to the sequencer (an operator-only request), which checks that every token is valid, that no two come from the same authority and that at least `P_k_tsa` authorities are covered, then appends one **seal record**: `S`'s checkpoint (origin, size, root) and its tokens, signed with the log key under signature kind 3 (§7.1, §7.8). Only the log key can sign a seal record, so nobody else can create one. **Only the seal request can append one** (D59): the sequencer refuses any entry beginning with `rpl-seal-record/` on every append path other than the operator-authenticated seal request (and entry 0, the operator-pinned genesis, starts with format byte `0x03`, or `0x02` for a format-2 genesis, and is skipped by the seal scan, §7.8), so nobody can replay a valid record as a duplicate seal or wrap its signed kind-3 note in altered framing or tokens. The sequencer admits one seal or nudge request at a time (a request is refused, not queued, while another seal or nudge is in flight or waiting unsequenced, even if the request that submitted it has gone) and keeps a **seal floor**, the size of the last seal record it accepted, in durable state. It writes the floor before the record can be sequenced and refuses any seal request with `size(S) ≤` the floor. A crash or failed append after the floor moves loses that seal and the operator takes a later one: a missing seal only delays, while two records with non-increasing sizes would be evidence of misbehaviour. The floor rule has no exception (D60). A floor refusal is a `409` carrying the response header `rpl-seal-floor: <floor>` (unsigned decimal without leading zeros), and no other refusal does. If the log then stays at or below the floor, the operator may append one **seal nudge**, the entry `rpl-seal-nudge/v1\n<floor>\n` (unsigned decimal without leading zeros, timestamp-authority phase only, at most `max_entry_size` bytes), through an operator-only request: the sequencer appends it only when a seal floor is set (`floor ≥ 1`) and the log has a non-empty checkpoint with `0 < size ≤ floor` (refusing an unset floor, an empty or uncheckpointed log, or `size > floor` with `409`), sharing the seal gate and detached pool latch (at most one seal record or nudge per pool). A seal nudge is an ordinary entry: it is not a seal record, carries no signature, never counts, raises no alarm and moves no floor, and it is sealed like any other entry. Every append path other than the operator's nudge request refuses entries beginning with `rpl-seal-nudge/`, so every nudge is the operator's. If the record thought lost was in fact sequenced (a stale read of the log's size), the nudge only adds one ordinary entry after it, and sizes still strictly increase. A seal record is one `tlog-tiles` entry of at most `max_entry_size` bytes (at most 65 535, Appendix A). It signs (kind 3) a note listing `S`'s checkpoint text and the SHA-256 of each token, and carries the tokens beside the note. At 65 535 bytes with the code-1 log key, about 48.7 KB remain for tokens and their per-token lines: at least six public tokens with their certificates (the largest tokens of all six D51-compliant organisations, measured 2026-12-10, each carrying its signing certificate and its issuing CA as D66 requires, total 37,041 bytes, making a 54,359-byte record with a 128-byte origin), and the sequencer refuses a record exceeding `max_entry_size` before signing. A seal record at index `i` is valid if it and its signed note are well-formed, its kind-3 signature verifies under a log key and binding, `S` names the log's origin, `0 < size(S) ≤ i`, `S` is consistent with the log (O27: its root is the log's root at its size), it carries at most `|P_tsa_list|` tokens with pairwise distinct SHA-256 hashes, each matching the hash listed in the signed note, and at least `P_k_tsa` distinct authorities verify under their issuing-CA pins (D66, confirmed by the CTO, 2026-12-10: a CA carried in the token directly issues its signing certificate, under the rule of §7.8), taking the first valid token per authority by name (`crates/rpl-tsa`; invalid tokens and further tokens from an already-counted authority are ignored). **`S` is a seal exactly when its record counts** (D59): scanning every entry from index 0 (verified as the log's pinned genesis, §7.8) in log order with no gaps, each authenticated against a mirrored checkpoint, a valid seal record counts if and only if its size is strictly larger than every earlier counted record's, so at most one record, the first valid one, counts for any size. A scan may instead resume from saved progress (D62, *the orchestrator's reading*): a complete scan that raised no alarm saves its state (the log's binding, the verifier's version line, the witness policy's digest, the checkpoint it completed, its floor, and each counted seal's size and leaf index), and a later scan resumes from it only after a consistency proof from the saved checkpoint, reading only the newer entries with exactly the verdicts of a scan from index 0; a state of another binding, verifier or policy (a locally distrusted pin changes the digest, as does the pin kind, D66) never resumes, and a log that doesn't extend the saved checkpoint is a fork or rollback, a safety stop. **A record whose kind-3 signature verifies is the operator's, so any structural defect in it raises an alarm as self-verifying evidence of misbehaviour** (D59). Structural defects are: a malformed record or note; a note naming another origin; `size(S) = 0` or `size(S) > i`; a root that isn't the log's at `size(S)`; more than `|P_tsa_list|` tokens; duplicate tokens; a carried token that isn't the one its note lists; or a size not above the largest size of an earlier valid record. Defects in bytes outside the signed note text (framing, extra or non-canonical signature lines, and carried tokens) and replay alarms (a duplicate or non-increasing size, since the signed note doesn't bind its leaf index) are evidence against the operator because no append path other than the operator's seal request accepts entries beginning with `rpl-seal-record/` (and leaf 0 is the pinned genesis, never scanned as a seal record). **A structurally sound record whose tokens don't reach `P_k_tsa` valid authorities is ignored without an alarm** and doesn't move the floor: tokens can stop verifying with no fault by the operator (a stricter verifier, or a verifier distrusting a compromised pin retroactively, §21). A record without a valid kind-3 signature proves nothing and is ignored. `S`'s `T_ckpt` and `T_late` are computed from the counted tokens (the first valid token per authority) in the record that counts (the `T_ckpt` and `T_late` bullets below). **A record that is valid but doesn't count gives no times** (D59): relying parties find the counted record by scanning **every** entry contiguously from index 0 (verified as the log's pinned genesis, §7.8) in log order with no gaps, each authenticated against a mirrored checkpoint (or resume their own saved scan, which reaches the same verdicts, D62), so that no seal record can be hidden from the scan, and all parties reach the same O3 and O9a verdicts. Tokens anywhere else in the log, or supplied out of band, never count: public authorities are stateless and will timestamp an old checkpoint at any time, so a late token could otherwise frame an honest operator under O9a. Because everything about a seal is one log entry, editing the operator-hosted mirror (D49) can't change a seal or its times without forking the log, which a returning client detects by consistency. **A seal is final once a mirrored checkpoint covers its seal record** (normally within token-fetch time plus `P_batch` plus mirroring, so a seal is final shortly after it is taken, and `P_seal_max < P_mmd` with that margin still suffices). Until then relying parties treat it as unverified. The operator can still delay fetching tokens or withhold a seal record. Times then only move later, never earlier: O3's unpredictability stays safe, and O9a only tightens against the operator. But a late seal can push an honest submitter's tightly chosen beacon round out of O3's window, and it delays O9b and O21 deadlines, so submitters choose `r` with the margin of §7.6, and a mirror that advances without new counted seal records alarms after `P_seal + P_mmd` (§7.3). The seal record's and seal nudge's byte layouts are specified normatively in `crates/rpl-tlog` (`seal.rs`, with a pinned seal-record test vector; seal records and seal nudges follow D57, D59 and D60, all confirmed by the CTO, 2026-12-10). The initial `P_tsa_list` and `P_k_tsa` are pinned in the log's genesis verifier configuration. Before custodians exist, changes are operator-signed with `P_param_delay` seals' notice (a bootstrap residual, §21); once custodians exist, §7.5 applies (`P_k_cust` custodian cosignatures). Historical seals verify under the `P_tsa_list` and `P_k_tsa` active at their size, so removing a retired or compromised pin never invalidates past seals. Every `ParamChange` to `P_tsa_list`, `P_k_tsa` or `P_clock_skew` must preserve D55 (distinct organisations), D56 and D66 (one to four issuing-CA pins per authority, distinct names, no pinned certificate hash repeated within or across authorities), D58 (`P_clock_skew` at least the largest stated accuracy) and `3 ≤ P_k_tsa ≤ m ≤ 64`. Verification is offline (no CRL or OCSP; `crates/rpl-tsa` checks only that `genTime` lies in the signing certificate's and the pinned issuing CA's validity periods), so a compromised or retired pin still counts for its authority until a `ParamChange` removes it and `P_param_delay` seals elapse, and a compromised issuing CA vouches for every signing certificate it issues (§21). Moving from the timestamp-authority phase to witness phase 2 or 3 (§7.4) is recorded by a cutover `ParamChange` (pinned by verifiers at its effective seal size); after cutover, TSA-only seals are rejected, preventing downgrade. Timestamp authorities attest time only and don't check consistency. In this phase: (a) G1 non-equivocation rests on clients' checkpoint caches and the mirror (§7.3); (b) O3 binds contributors who can't fork the log, not an adversarial operator (who can pre-timestamp multiple forks before `round_time(r)` and publish only the winning fork afterward; §21, accepted as a residual by the CTO (2026-12-09, D50)); and (c) held-out custody (§16, O10) is unavailable until witness phase 2 or 3 and an independent mirror are active (§7.4, §16.1).
- **Granularity.** Witness cosignature timestamps (C2SP `subtree/v1` and composite) are floored whole seconds, and RFC 3161 `genTime` values are floored to whole seconds. An honest authority's `genTime`, including its stated accuracy, is within `P_clock_skew` of true time: `P_clock_skew` is at least the largest accuracy any authority in `P_tsa_list` states (D58). (`crates/rpl-tsa` records a token's stated `TSTInfo.accuracy` but doesn't reject on it; an authority whose actual clock error or stated accuracy exceeds `P_clock_skew` counts as faulty toward `f_tsa` under A-tsa.) A timestamp of `t` seconds represents an honest clock reading strictly below `t + 1 s` (covering `[t, t + 1)` for floored timestamps and `[t − 0.5, t + 0.5]` for round-to-nearest authorities). Every check rounds in the safe direction: an **upper bound** on when something existed (and thus the **lower bound** on a future beacon round) uses `t + 1 s`, giving `round_time(r) ≥ T_late + 1 s + P_clock_skew` (*the orchestrator's reading*, matching `crates/rpl-tlog`'s millisecond integer check `t + 999 ms + margin < deadline`). Because the honest clock reading lies strictly below `t + 1 s`, existence time is strictly below `T_late + 1 s + P_clock_skew ≤ round_time(r)`. Symmetrically, a **lower bound** on when an honest attester saw a seal uses `t − 1 s` (strictly below `[t, t + 1)` for floored timestamps and `[t − 0.5, t + 0.5]` for round-to-nearest authorities), giving O9a's accusation bound `T_ckpt − 1 s > merge_deadline + P_clock_skew` (D54).
- **`T_ckpt`** of a seal is the median of its sorted attestation times `t_0 ≤ … ≤ t_{m−1}`: the **lower middle** element `t_{⌊(m−1)/2⌋}` (*the orchestrator's reading*, pinned by O23's Lean proof, `lean/ProvenanceLedger/Time.lean`, whose `tCkpt_eq_lowerMedian` shows it matches `crates/rpl-tlog`'s sort-and-index computation). It lies between honest timestamps whenever `2·f_wit < P_k_wit` (or `2·f_tsa < P_k_tsa` in the timestamp-authority phase) (O23). During single-witness bootstrap, it's that witness's timestamp, and this is stated as a bootstrap residual.
- **`T_late`** of a seal is its latest attestation time. With fewer than `P_k_wit` colluding witnesses (or fewer than `P_k_tsa` faulty authorities), at least one attestation is honest, so everything in the seal existed strictly before `T_late + 1 s` on that honest signer's clock (strictly before `T_late + 1 s + P_clock_skew` in true time). Unlike `T_ckpt`, this holds even when up to `P_k_wit − 1` witnesses (or `P_k_tsa − 1` authorities) collude; a colluder can only push `T_late` later, which makes checks fail (a liveness cost), never pass (D47).
- **Overdue receipts (D54)** are judged on the seal's `T_ckpt`, like every other deadline (D47). While `2·f < k` (`f_wit`, `P_k_wit`, or `f_tsa`, `P_k_tsa` in the timestamp-authority phase), `T_ckpt` lies between the smallest and largest honest attestation times (O23). So `T_ckpt − 1 s > merge_deadline + P_clock_skew` means some honest attester's clock read above `merge_deadline + P_clock_skew`, and its true time was after `merge_deadline`: **no false accusation**. Conversely, faulty attesters can't pull `T_ckpt` below the earliest honest attestation, so a seal every honest attester saw later than `merge_deadline + 2·P_clock_skew + 2 s` (true time) crosses the bound: **no suppression** beyond the rounding and skew margin. (The earliest attestation time was first proposed. It prevents false accusations even under `f < k`, but one backdating attester could suppress every accusation, so it was rejected.)
- A record's `T_ckpt` and `T_late` are those of the first **seal** that includes it (D53): batch checkpoints carry no attestations. **No guarantee reads a time field written by the operator**, including a receipt's `sequenced_at`, which only fixes the receipt's own deadline.

### 7.3 Mirrors
- Each witness publishes the checkpoints it cosigns to a mirror it operates, or to an independent append-only service. The operator has submit rights at most, and never admin rights (A-mirror).
- A mirror whose readers see a separate copy of its head (a `checkpoint` or "latest" object beside the immutable per-size checkpoints) treats the largest immutable checkpoint as authoritative and keeps the copy byte-identical to it. After an interrupted publish, the publisher repairs a missing or stale copy (one byte-identical to an earlier mirrored checkpoint) on its next run, even when idle; any copy byte-identical to no mirrored checkpoint (including any copy on an empty mirror) is a safety alarm and is never overwritten (D60).
- The verifier CLI checks consistency proofs, pins the last mirror head it saw, never treats an unattested batch checkpoint as verified on its own, and treats a served checkpoint as unverified until a mirrored **seal** equal to or extending it is checked against the mirror (in the timestamp-authority phase: scanning every entry from index 0, verified as the genesis, in log order with no gaps against a mirrored checkpoint, or resuming the checking party's own saved scan with the same verdicts (D62; `rpl-publisher check-mirror` and every audit scan from index 0), a seal record that counts whose sealed checkpoint `S` equals or extends the served one, §7.2; entries past `size(S)` are covered by the mirror but not sealed by `S`), alarming if a served checkpoint stays uncovered (or the mirror produces no new seal, which in the timestamp-authority phase means no new counted seal record, D57, D59) past `P_seal + P_mmd`.
- **Before independent checkpoint mirrors** (D49, the CTO's ruling under D48's condition that deployment never waits on partner agreements): the **checkpoint mirror** (never the independent ciphertext storage mirror of A-storage / §15 / §16.2) may be an existing public append-only transparency service (which satisfies A-mirror if the operator has no admin or rewrite rights; declined for now as mirror and clock under D50) or an operator-hosted public repository. **The first deployment's checkpoint mirror is a public GitHub repository** (D61), held with a different provider from the log's Cloudflare host. The publisher's push token is a Cloudflare secret too, so separate providers alone don't stop a Cloudflare compromise from rewriting the mirror's current tree. To keep earlier checkpoints against a Cloudflare-only compromise, the mirror branch is protected against force-pushes and deletion, and the push token has contents rights only, under an identity that can't bypass the protection (no admin bypass; the orchestrator's reading, extending D61, confirmed by the CTO, 2026-12-10). Even so, such a token can push a fast-forward commit that overwrites or deletes `checkpoint` and `checkpoints/*` at the branch tip with a forged fork, so earlier mirrored checkpoints survive a Cloudflare-only compromise only in **earlier Git commits**: a returning client that pinned a head, or an auditor that reads the branch's commit history, detects the fork, but a reader of the branch tip alone (raw file URLs, a shallow clone, or a working-tree check such as `rpl-publisher check-mirror`) does not. Conversely, a GitHub compromise alone can't sign checkpoints, but a compromised repository or organisation admin (or an adversarial operator) can remove the protection, force-push, roll the mirror back, withhold newer seals, or delete the repository and its history. It is still operator-hosted, so this paragraph's limits apply. Under an operator-hosted checkpoint mirror, A-mirror does not hold: a returning client that pinned a head detects a rewrite of what it saw, but first-time readers, ephemeral verifiers, and non-gossiping clients or relying parties cannot detect a rewrite or split view, and O26's split-view and relying-party gate guarantees (`Log.lean`'s `log_split`, `log_mirror`, `relyMirrored`) do not hold (§21).
- **The seal publisher Worker** (D64, *the orchestrator's reading*, except the HMAC on its state and its Appendix A limits, both confirmed by the CTO, 2026-12-10; `crates/rpl-publisher-worker`). Every `P_seal` its Cron Trigger checks the safety latch, proves the GitHub mirror's history, runs one publisher run (§7.1) resuming the saved scan (D62), and takes one step of the rolling audit:
  - **The mirror's history, before every run.** The Worker keeps the mirror's last **verified commit**. Each run walks first parents from the branch tip back to it, at most `MAX_CATCHUP_COMMITS` commits, and checks each commit's file list against a strict allowlist: at most one new `checkpoints/<size>`, added (not renamed) and above every entry so far, and the head copy `checkpoint` added or modified; nothing else, and a file list that may be partial fails closed. Every entry a walked commit adds is read where it was added and must open under the genesis policy (the log's signature) as a checkpoint of the size its path names, and at the tip the head copy must be byte-identical to the largest entry. Any violation (a deletion, a modified or renamed entry, a rolled-back head, another path, a merge, a chain too long, a verified commit that isn't an ancestor, a foreign head copy) is a safety stop before the publisher runs. So no run lists `checkpoints/`, and a run's cost doesn't grow with the mirror.
  - **One atomic commit per publish.** A publish adds the new entry and points the head copy at it in one commit whose only parent is the commit verified, and the non-forced ref update is the compare-and-swap: if the branch moved meanwhile, the publish is refused and retried. Nothing is ever deleted or rewritten.
  - **What a writer without the log key can still do.** A GitHub-only writer (a leaked push token, with the branch protection on) can't delete or rewrite a mirrored checkpoint, roll the head back, point the copy elsewhere, or plant an entry the log didn't sign without the next run latching. It can mirror a genuine log-signed checkpoint that was never sealed (from the log's served checkpoint): that is genuine log history, which the seal scan (§7.2) never counts as a seal (and the publisher's next run still seals the unsealed entries); `rpl-publisher check-mirror` reports a mirrored checkpoint only if it covers no counted seal record at all (so once an earlier seal exists, a later unsealed checkpoint passes `check-mirror`). Between two runs the tip's files can be wrong for readers, who verify every note.
  - **Authenticated state** (HMAC confirmed by the CTO, 2026-12-10). The saved scan state, the audit's progress and the verified commit live in a dedicated R2 bucket, each authenticated with HMAC-SHA256 under the Worker secret `STATE_HMAC_KEY` (at least `MIN_STATE_KEY_LEN` bytes), domain-separated by the object's key; a tag that doesn't verify is evidence of tampering, a safety stop, never a reason to discard the object; an unreadable verified commit or saved scan state stops the run (counted as a failure, never a scan from index 0, which one invocation couldn't finish on a large log), an unreadable latch stops the run and pages at once, and an unreadable audit state pages and skips the audit step without failing the sealing run. Saved scan state is trusted input (D62), and the bucket is writable by anyone with the Cloudflare account's storage access (a leaked R2 token, a misconfigured binding), a weaker boundary than the Worker's secrets; the HMAC makes forging state need the Worker secret. It doesn't stop replaying or deleting an older object the Worker wrote, nor a Cloudflare account compromise (§21): an older object is true of a prefix of the same log, so replay or deletion never causes a wrong verdict, though it can stall sealing until the operator restores state with `bootstrap-worker-state`, or keep the rolling audit from completing (§21).
  - **The rolling audit.** After every successful run the Worker takes one bounded step of a scan from index 0 (at most `audit.max_entries` entries, `audit.max_seal_records` seal records and about `audit.max_tile_fetches` tile fetches), keeping its progress apart from the saved scan state. A cycle's target is the saved state's checkpoint when the cycle starts, so a busy log can't starve it; each step proves that the log extends the target and the audit's progress, and at the target the audit proves the log extends the saved state's current head and requires the counted seals below the smaller of the two heads (and the whole state when they match) to agree with the saved state's. A disagreement, a fork or a scan alarm latches at once. Audit alerts page on an unreadable or undecodable audit state (skipping the step or restarting the cycle), on the **stall timer** (no step has made progress for `audit.stall_alert_hours`, measured from the last progress saved, so it has no anchor until a step has saved some), and on the **cycle budget** (a cycle has run longer than `max(audit.alert_after_hours, CYCLE_BUDGET_FACTOR × expected)` hours, `expected` being the steps its target needs at least times the trigger interval, rounded up to an hour), which grows with the log so a large log never pages for its size alone.
  - **The safety latch and alerts.** A safety error writes a latch to the bucket and pages; every later trigger only logs until an operator clears it by the runbook (`crates/rpl-publisher-worker`'s README): inspect the mirror's history and run `check-mirror` on a clean clone, resolve the cause, and where the verified commit must move past a forbidden commit or the state must be rebuilt, run `rpl-publisher bootstrap-worker-state`, which runs the whole `check-mirror` on a clean clone and writes the verified commit and the scan state at the mirror's head, authenticated, for the operator to upload (also for a first deployment on a non-empty mirror and before deploying a verifier that changes the scan state's verifier line). Any other failure is counted and retried by the next trigger, paging from `alert_after_failures` consecutive failures. After every completed run the Worker also pings an outside heartbeat, and it reports a safety stop to the heartbeat at once (D73, §7.9.2).

### 7.4 Witnesses
- k-of-n C2SP `tlog-witness` cosigning: `P_k_wit` of `P_n_wit`, with `2·P_k_wit > P_n_wit`. A cosignature counts toward `P_k_wit` only if it is post-quantum: C2SP `subtree/v1` (ML-DSA-44) or the log's composite (D51). Ed25519 `cosignature/v1` cosignatures count for nothing.
- Two inconsistent cosigned checkpoints need the sequencer's key plus at least `2·P_k_wit − P_n_wit` witness keys. Median time needs an honest majority of signers, `2·f_wit < P_k_wit`. **So the tolerated collusion is `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`**, and liveness tolerates `P_n_wit − P_k_wit` unavailable. For example, 4-of-5 tolerates 1 colluding and 1 unavailable.
- **Bootstrap**, in order:
  1. the timestamp-authority phase (§7.2), with no witnesses;
  2. one external witness plus its mirror, which already makes equivocation require that witness's collusion;
  3. k-of-n.

  Moving from phase 1 to phase 2 or 3 is recorded by a cutover `ParamChange` (§7.2); after cutover, TSA-only seals are rejected. Witnesses may come from partners or from an existing public witness network, if it accepts this log. Deployment doesn't wait on either (D48). A self-run witness is only a fallback if neither TSAs nor an external witness are available, and is stated as a residual (§21: it provides no independence from the operator).

### 7.5 Parameter changes
- `ParamChange` records take effect at least `P_param_delay` seals after inclusion, and `P_param_delay ≥ P_param_delay_min` is a hard bound.
- **Every `P_*` parameter in Appendix A needs cosignatures from `P_k_cust` custodians as well as the operator**, except a narrow operational allowlist: `P_seal`, `P_batch`, `P_cert`, `P_budget`. (Deployment settings such as `max_entry_size` and the seal publisher Worker's limits (Appendix A, D64) are sequencer or publisher configuration, not `ParamChange` parameters.) (Before custodians exist, `P_tsa_list` and `P_k_tsa` may change by operator-signed `ParamChange` with `P_param_delay` seals' notice as a bootstrap residual; once custodians exist, this rule applies in full; §7.2, §21.)
- **Hard bounds** (constants, Appendix A) can't be crossed by any `ParamChange`. They include `P_disclosure ≤ 30 days`, `P_hazard_default ≤ P_hazard_cap ≤ P_hazard_cap_max`, `P_param_delay ≥ P_param_delay_min`, `P_rep[proof] = 1`, `P_seal_min ≤ P_seal ≤ P_seal_max`, `P_seal_max < P_mmd` (confirmed by the CTO, 2026-12-10, D58, so `P_mmd` always leaves headroom for sealing, attestation (in the timestamp-authority phase, token fetch plus `P_batch` for the seal record) and mirroring), `0 < P_batch ≤ P_seal_min` (so batches are always at least as frequent as seals, and `P_batch` is a latency setting that can't touch a guarantee; D53), `P_cert ≤ P_cert_max`, `P_k_tsa ≥ 3` (with `3 ≤ P_k_tsa ≤ |P_tsa_list| ≤ 64` when authorities are configured, the D55, D56 and D66 uniqueness invariants, and `P_clock_skew` at least the largest stated accuracy, D58), so even the operator-only parameters can't be pushed far enough to break a guarantee.
- **Never retroactive:** an item's caps and reveal schedule are frozen at its creation time (O16).

### 7.6 Randomness
drand, through a two-stage seal:
1. A record names a future round `r`, with `round_time(r) ≥ T_late(record) + 1 s + P_clock_skew` (*the orchestrator's reading*, matching `crates/rpl-tlog`) and `round_time(r) ≤ T_ckpt(record) + P_beacon_lag`. The lower bound reads the latest attestation (D47); because an honest clock reading lies strictly below `t + 1 s`, existence time is strictly below `T_late(record) + 1 s + P_clock_skew ≤ round_time(r)`. The upper bound, which only limits how far ahead a record may look, reads the median. Because `T_late(record)` and `T_ckpt(record)` come from the record's first **seal** (not its batch checkpoint), submitters must choose `r` past the next seal, and `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` (confirmed by the CTO, 2026-12-10, D58; note: choosing `P_beacon_lag > P_mmd + 2·P_clock_skew + 1 s` also tolerates sealing delayed up to `merge_deadline`).
2. The beacon record is appended once `r` is published.

Witnesses stay hash-only. **Verifiers, replayers and custodians' services reject as invalid** any record whose named round violates these bounds against its own seal's `T_late` and `T_ckpt` (O3). Here `T_late(record)` and `T_ckpt(record)` are those of the first seal that includes the record (§7.2, D53).

In the timestamp-authority phase (§7.2), O3 holds against contributors who can't fork the log, not against an adversarial operator (who can pre-timestamp conflicting forks before `round_time(r)` and publish one afterward; §21, accepted as a residual by the CTO (2026-12-09, D50)). drand's BLS12-381 signature exposure is a stated residual (A-beacon, §21, D52).

### 7.7 Triggers for replicated BFT
Any of these is a trigger:
- outside parties' funds or compute flow through RPL-gated decisions and they reject the operator as liveness arbiter;
- censorship incidents exceed `P_censor_tol`;
- the stakes make the operator a bribery target.

### 7.8 Genesis
Entry 0 of every RPL log is its **genesis**: a canonical binary record (at most 65,535 bytes, one `tlog-tiles` entry) that pins the log's identity, keys and attestation policy (D48, D51). Format 3 (D66) holds, in order (list order is significant and enters the pin):
- the **origin** (`1..=128` bytes of printable ASCII `0x21..=0x7e`, excluding `+`, not starting with `/`), which is the checkpoint origin line and the log key's `signed-note` key name (the production log's origin is `rpl.stationhouse.ai/log`, the CTO, D65);
- the **log's composite signing keys** (at least one), each tagged with its `rpl-sig` algorithm code (`1`, `2`, or `3`; `crates/rpl-sig/src/lib.rs`), with pairwise distinct public-key bytes (even across codes) and pairwise distinct 4-byte `signed-note` key IDs (the format allows codes 1 to 3, but `rpl-ops genesis` and the sequencer's build refuse a log key of any code but 1, the only code the sequencer signs with, D63);
- the **witness policy**: `n` witnesses (each with a valid `signed-note` key name of `1..=255` UTF-8 bytes without whitespace, `+`, or control characters, pairwise distinct and distinct from `origin`; algorithm `subtree/v1` ML-DSA-44 with a 1312-byte key, or reserved composite; and pairwise distinct verifier keys) and threshold `P_k_wit` (`0 ≤ P_k_wit ≤ n`, with `2·P_k_wit > n` whenever `n > 0`, so `P_k_wit = 0` iff `n = 0`);
- the **timestamp-authority policy**: `m` authorities (`0 ≤ m ≤ 64`, matching `crates/rpl-tsa`), at most one per organisation (D55; each entry's legal operator, URL and stated accuracy are recorded in the genesis documentation, so ownership and D58 can be audited, since code can't check them), each with a `1..=255`-byte UTF-8 name without control characters and **one to four** SHA-256 hashes of DER-encoded X.509 **issuing-CA** certificates (D56, D66: a token counts for an authority if a CA it carries matches any of the authority's pins and directly issued its signing certificate, under the rule below, and the authority still counts once; names are pairwise distinct, and pin hashes are distinct both within each authority and across all authorities) and threshold `P_k_tsa` (`P_k_tsa = 0` when `m = 0`; `3 ≤ P_k_tsa ≤ m` when `m > 0`, enforcing §7.5's `P_k_tsa ≥ 3` hard bound);
- the **bootstrap phase**: `1` = timestamp-authority phase (requires `m > 0` and `n = 0`, hence `P_k_wit = 0` and `3 ≤ P_k_tsa ≤ m`) or `2` = witnessed phase (requires `P_k_wit ≥ 1`; timestamp authorities may be omitted with `m = 0, P_k_tsa = 0`, or listed with `3 ≤ P_k_tsa ≤ m`). An unattested phase is forbidden in an RPL genesis. (The sequencer's external-genesis mode, D72, runs another tenant's log under an unattested policy, with that tenant's own leaf 0, binding and keys; it is not an RPL log, and its signatures never verify under an RPL binding.)

**When a token counts for an authority (format 3, D66, the orchestrator's reading of the CTO's best-practice ruling, confirmed by the CTO, 2026-12-10).** A token counts for authority `A` if and only if:
- the CMS `SignedData` and `TSTInfo` checks of `crates/rpl-tsa` pass (strict DER, D51 algorithms, the signed attributes binding the signer certificate by hash, the signature, the imprint over the checkpoint text);
- the **signer** `S`, the unique certificate the `SignerInfo`'s `sid` identifies (two different matching certificates reject the token), has a critical extended key usage of exactly `id-kp-timeStamping`, a key usage (if present) allowing `digitalSignature` or `nonRepudiation`, is not a CA (`basicConstraints` absent or `cA` false), has a D51 key (RSA-3072 to 8192, or P-384), and `genTime` lies in its validity period;
- an **issuer** `I` in the token's **own certificate bag** (never one supplied out of band) has a SHA-256 equal to one of `A`'s pins, `I.subject` equals `S.issuer` (as DER), `I` is a CA (`basicConstraints` present with `cA` true, and `keyCertSign` if it has a key usage), has a D51 key, has `genTime` in its validity period, includes `id-kp-timeStamping` or `anyExtendedKeyUsage` in its extended key usage if it carries one (of either criticality; absent, it is accepted), and `S`'s signature verifies under `I`'s key with an allowlisted algorithm (`sha256WithRSAEncryption`, `sha384WithRSAEncryption` or `sha512WithRSAEncryption` for an RSA key; `ecdsa-with-SHA384` for a P-384 key), with `S.signatureAlgorithm` equal to the algorithm in `S`'s signed part; a malformed or repeated `basicConstraints`, key usage or extended key usage extension on `I` disqualifies it;
- **no ambiguity across authorities:** every pinned CA in the bag that passes the issuer checks above (before filtering by `genTime`, the stricter fail-closed order) belongs to `A` alone; if valid pinned issuers in the bag belong to two authorities (for instance, two CA certificates sharing a subject and key, such as a re-issued or cross-signed CA, pinned by two authorities), the token counts for neither.

The chain is **one level** only (`S` issued directly by a pinned `I`; nothing above `I` is examined), and verification is offline, with no CRL or OCSP. Every signer constraint is checked against `S` and only `S`: the certificate bag serves only to find candidate issuers, so no other certificate in the token can stand in for the signer (the lesson of CVE-2026-39984). Counting fails closed: the genesis refuses a pin repeated within or across authorities, and a token matching valid pinned issuers of two authorities counts for neither (above). The witness policy's digest binds the pin kind, so a scan state saved under one kind never resumes under the other (D62).

The **genesis pin** is entry 0's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ genesis bytes)`. Every log signature binds the pin, origin, key-ID domain (`"stationhouse/rpl-key/1"`), context prefix (`"stationhouse/rpl/1/"`), and signature kind (`1` = checkpoint, `2` = receipt batch, `3` = seal record, D57) so a signature made under one genesis, kind, or tenant never verifies under another; the normative signature, signed-note embedding, and test vectors are in `crates/rpl-tlog/src/composite.rs` and `crates/rpl-tlog/tests/vectors/composite-v1.txt` (and `rpl-receipt-batch/v1` is in `crates/rpl-tlog/src/receipt.rs`). A verifier is configured from the genesis and checks, through a leaf-0 inclusion proof (length `≤ 64`, requiring `size > 0`, or by consistency from an already-verified non-empty seal), that the genesis is leaf 0 of every seal it accepts. The byte layout is **format 3**, normatively specified in `crates/rpl-tlog/src/genesis.rs` from `rpl-tlog` 0.6.0 (module documentation, with test vectors in `genesis-v3.txt`): format 2's exact layout with format byte `0x03`, its pins being issuing-CA hashes (D66). Format 2 (`rpl-tlog` 0.4.0 to 0.5.0, test vectors in `genesis-v2.txt`), whose pins are signing-certificate hashes, is superseded but still decoded with that meaning; no deployed log uses it. Format 1 (one pin per authority) was retired before any deployment and is rejected. Decoding is strict: one canonical encoding per genesis, exact key lengths, and no trailing bytes. The genesis does not encode Appendix A numeric parameters or custodian keys; later policy changes come through `ParamChange` records (§7.5), and the genesis itself never changes.

### 7.8.1 The production genesis (D70)

The CTO approved the production log's genesis on 2026-12-10. These are public deployment facts; anyone can check them against the genesis bytes.

- **Origin:** `rpl.stationhouse.ai/log` (D65).
- **Format:** 3 (D66).
- **Log keys**, in order: two code-1 composite keys (D63, D65), the active key, then the standby key, with RPL key IDs (in the key-ID domain `stationhouse/rpl-key/1`):
  1. active: `f80289a53cb53496056ffecb24b0ad2fc2917bf230cf12db9d99898ed60432dc`
  2. standby: `379b06169d11afa43f879b9582326ecedd6f77047b63e54d4752a175e5bdaf64`
- **Witness policy:** no witnesses (`n = 0`, `P_k_wit = 0`).
- **Timestamp-authority policy:** `P_k_tsa = 3` of the six D61 authorities, in this order, each pinned by the SHA-256 of its issuing-CA certificate's DER (D66). The names are the genesis's own identifiers:

  | # | Authority | Issuing-CA pin |
  |---|---|---|
  | 1 | `digicert` | `ca0b1554ecd901ea19dcad8749e9f2648c8d6dfcea1add9d2c2109415bb82ccd` |
  | 2 | `sectigo` | `38b52fe70bdde4ecf34d77498d7cbfe48efd83294dca04de01868f7735d2db79` |
  | 3 | `globalsign` | `52373a21b95b5e6de12a2bcf0ffb7d6a633b4caad725f64f6236fbe989dbc29e` |
  | 4 | `microsoft` | `36e731cfa9bfd69dafb643809f6dec500902f7197daeaad86ea0159a2268a2b8` |
  | 5 | `certum` | `f882effc16de28d508c092e35825b00242cf963071c279ef09310d9d95784b35` |
  | 6 | `identrust` | `33543a2cb830cc879ec1fe9270607e329ff9ae120ba9d8fc2cdb5bfafbd641b3` |

- **Bootstrap phase:** `1`, the timestamp-authority phase (D48).
- **Size and build:** 5,545 bytes, built with `rpl-ops` from tag `ops-v0.2.0`.
- **Genesis pin** (`SHA-256(0x00 ‖ genesis bytes)`, §7.8), the value verifiers pin out of band:
  `f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893`

The genesis bytes are committed as `crates/rpl-log-worker/genesis.production.bin` (with `genesis.production.json`, its documentation), and the log has been live since 2026-12-11 (§7.9.1).

### 7.9 Deployment plan (D69)

**The first deployment is the log substrate only** (the CTO, 2026-12-10): the genesis (§7.8.1), the sequencer (§7.1), sealing (§7.2), the checkpoint mirror (§7.3) and the publisher Worker's audit (§7.3). The records layer, meaning the §9 schema, the consensus engine integration and the contracts of the interaction models (D67), is deployed in later versions. Until then no record entries are appended, so the log holds only log-level entries: the genesis, seal records and any seal nudges (§9). *The orchestrator's reading* of how: the production sequencer's `SUBMIT_TOKEN` stays unset, so `POST /add-entry` fails closed (`401`), while the operator's separate `SEAL_TOKEN` keeps `/seal` and `/seal/nudge` working.

**Starting the log** (`rpl-log-worker` 0.4.2, *the orchestrator's reading*). Azul creates a log (its size-0 checkpoint, with the genesis queued as entry 0) only when a request reaches its own request handler or alarm, and with `SUBMIT_TOKEN` unset no `add-entry` ever does. So the operator starts the log with `POST /init`, gated by `SEAL_TOKEN` as `/seal` is, in every bootstrap phase. It appends nothing but the genesis that Azul queues on an empty log, is idempotent, touches neither the seal floor nor the seal gate, and answers with the checkpoint's size. It relies on Azul initializing the log before answering a path it doesn't route with `404` (§21).

Later versions add entry kinds and redeploy the Workers; nothing in the genesis changes, because the genesis pins only the log's identity, keys and attestation policy and encodes no record kinds or Appendix A parameters (§7.8). (A redeploy whose verifier changes the saved scan state's verifier line rebuilds the publisher Worker's state with `bootstrap-worker-state` first, §7.3.) Two things need more than a redeploy:
- **Post-genesis `ParamChange`** (§7.5), not yet built (§7.1). It is needed to rotate timestamp-authority pins, to add witnesses (the cutover from the timestamp-authority phase, §7.2, §7.4), and for registry changes (for example §8.3). Until it exists, an authority whose tokens come from an issuing CA it isn't pinned by stops counting. The first pinned issuing CA expires in 2032-06 (§21), but that isn't the deadline (*the orchestrator's reading*): an authority may move to a new issuing CA well before its pinned CA expires (four of the six pinned CAs carry a year in their names, two of them 2025), so an authority can stop counting at any time. For liveness, `P_k_tsa = 3` of six tolerates three authorities that don't count (Appendix A), but each one that stops counting leaves one fewer that can be unavailable before sealing stalls. So post-genesis `ParamChange` is a near-term build, after the records layer and within months, not a 2032 deadline.
- **A compromised log key**, active or standby, needs a new log and genesis (§7.1, §21), since post-genesis key changes aren't specified yet.

### 7.9.1 The first deployment (D71)

The production log has been live since 2026-12-11, 23:41 UTC. `docs/DEPLOYMENTS.md` records what was deployed, from which commit, and what was verified; `docs/DEPLOY.md` is the runbook. These are deployment facts, not `ParamChange` parameters:
- **Workers:** the sequencer `rpl-log` (`rpl-log-worker` 0.4.3) at `https://rpl.stationhouse.ai`, the seal publisher `rpl-publisher` (`rpl-publisher-worker`, 0.2.0 since 2026-12-14) and the alert Tail Worker `rpl-alert` (0.1.0), all in one Cloudflare account, the one that holds the `stationhouse.ai` zone, deployed from `main` at `a655c4d` (tag `deploy-production-v1`). Each invocation's CPU limit is a deployment setting (Appendix A), more than ten times the heaviest invocation measured.
- **Region:** `wnam` (western North America) for the Durable Objects (`location_hint`) and the R2 buckets, so each round's writes stay local (the CTO, 2026-12-10). It can't be changed: a Durable Object stays where it was created, and a bucket can't be moved.
- **The log:** the genesis of §7.8.1, started by `POST /init` (§7.9); the first seal, of the tree of size 1, was taken by the 2026-12-12 00:00 UTC run with all six authorities' tokens. `SUBMIT_TOKEN` is unset (D69).
- **The zone rule** (the CTO, 2026-12-11): a WAF custom rule with the Skip action exempts only the log's hostnames from the zone's Security Level and Browser Integrity Check, so a challenge page never answers a verifier or the publisher. (The zone's plan refuses a configuration rule that turns Security Level off.)
- **The checkpoint mirror** `Station-House/rpl-checkpoints` (D61, §7.3), its branch protected against force-pushes and deletion with no bypass. Its push token is a fine-grained token of the CTO's own account, limited to that repository's contents (the CTO, 2026-12-11; no machine account exists), with a reminder to rotate it before it expires; a GitHub App per environment is the planned replacement (§21).
- **Staging** ran the same code on a disposable log, with its own genesis and keys, on 2026-12-11, and was torn down on 2026-12-12.

### 7.9.2 Monitoring and paging (D73)

The operator is paged in three independent ways (`docs/ALERTING.md`), so that no single provider's failure silences all three:
1. **Inside Cloudflare:** the Tail Worker `rpl-alert` (`crates/rpl-alert-worker`) receives every invocation of the sequencer and the publisher, and within seconds posts their alert, safety-stop and error lines and abnormal outcomes (an exceeded CPU limit, an uncaught exception) to Slack, de-duplicated and rate-capped per Worker (Appendix A).
2. **On GitHub:** the freshness check (`tools/rpl-freshness`, a scheduled workflow) reads only the public endpoints, as a relying party would, and pages when a receipted entry has stayed unsealed for `EARLY_PAGE_MINUTES` (half of `P_mmd`), when the log is behind the mirror or forked from it, or when the log or the mirror can't be read on two runs in a row. A weekly post shows that its schedule still runs.
3. **Outside both:** the seal publisher pings its own check on Healthchecks.io, a dead-man's switch, after every completed run, and reports a safety stop to the check's failure endpoint at once (the check then stays down until a run completes); the service pages (Slack and email) when no ping has arrived for the check's period plus its grace, or on a failure report. The ping URL is a Worker secret.

The CTO chose the Tail Worker and the freshness check (2026-12-10), one Slack webhook for every environment, each message naming its environment (2026-12-11), and Healthchecks.io for the outside heartbeat, keeping the freshness check alongside it as long as it costs nothing (2026-12-14; the repository is public, so its scheduled runs use no paid minutes). The thresholds are *the orchestrator's reading* (Appendix A). The heartbeat lives outside both providers because GitHub's scheduler proved unreliable: it fired one scheduled run in the first deployment's first 25 hours (§21).

## 8. Research ontology

The DAG is an ontology of the state of open DI research (D38). The record-level schema is **[stub]** (§9). Besides work on the platform, it holds experiments contributors ran on their own hardware and curated public science, work by aligned open-science labs added to colour in the ontology of the open DI research field, as goodwill toward those labs, and closed labs' published work where recording it creates no licensing or legal exposure for the platform (D67).

### 8.1 Core node kinds
All are kinds of `Artifact` (§9).

| Kind | Examples |
|---|---|
| Dataset | Pre- and post-training data, preference sets, eval sets (public, semi-private, private) |
| Environment | RL environments, simulators, sandboxes, eval harnesses |
| Pipeline | Post-training, RL and data pipelines (code + config) |
| **Code** | Specs, proofs, checkers, tools, tokenizers: anything a run executes or a result depends on that isn't a pipeline |
| Model | Checkpoints, adapters, fine-tunes |
| Run | Declared dispatches; exploratory sessions |
| **Trajectory** | RL rollouts, agent transcripts, recorded API responses, activation caches |
| Result | Typed metric rows: benchmark scores, speedrun times, competition entries |
| Finding | Structured statements with evidence edges, qualitative ones included (e.g. mech-interp) |
| Write-up | Notes, reports, papers. They cite results and findings |
| Competition | Speedruns and challenges: rules, target, leaderboard |

### 8.2 Core edge kinds (child → parent)

| Edge | Meaning | Taint | Contamination |
|---|---|---|---|
| `derived_from`, `trained_on`, `ran_in`, `produced_by`, `used_code` | Lineage | propagates | propagates |
| `evaluated_on` | A run or result was evaluated on a dataset | propagates | **no**, except into trajectories produced by that evaluation (`trajectory —produced_by→ run —evaluated_on→ holdout`), which then propagate via `trained_on` |
| `supports`, `refutes`, `replicates`, `fails_to_replicate`, `analyzes` | Epistemic or observational | no (flagged for review) | no |
| `competes_in` | A result entered in a competition | no | no |
| `supersedes` | Versioning | no | no |
| `retracts` | Starts taint at its target | — | — |
| `cites` | Credit | no | no |

### 8.3 Extensions
- A fixed core plus a **registry of extension kinds** (D39). Every extension **node** kind declares the core kind it specializes. Every extension **edge** kind declares the core edge it specializes, and inherits that edge's taint and contamination flags exactly.
- **Extensions can't change parameters:** no extension can lower `P_rep`, widen `P_tol` or extend a disclosure cap.
- Registry changes are logged records, effective after `P_param_delay`.

## 9. Records [stub]

The field-level schema and item lifecycle wait on the consensus engine integration PR (the CTO, 2026-12-05). `Artifact` is the abstract node record, and it carries a `kind` from §8.1. The records layer is deployed after the log substrate (D69, §7.9).

**Interaction models (D67, the CTO, 2026-12-10).** The RPL records all four:
1. results of experiments run on the platform, on any compute provider (the consensus engine integration feeds many of these);
2. non-experiment contributions, for example datasets the platform publishes;
3. experiments contributors ran on their own hardware, which they document in the log;
4. **curated public science:** work by aligned open-science labs, added to colour in the ontology of the open DI research field (D38), as goodwill toward those labs. A curator may also record closed labs' published work, as long as doing so creates no licensing or legal exposure for the platform, because records in the log can't be expunged. For curated work the log proves what the curator recorded and when, not how the originating lab ran the work nor that the lab endorsed the record (§5, §21).

**Trust tiers (D68, the CTO, 2026-12-10).** Every result carries a trust tier, at least (in ascending order):
- **self-reported:** declared by its author; the log proves who claimed what and when, not that it ran as described (§5, §21);
- **platform-recorded:** run through the platform's recording (§11);
- **replicated:** confirmed under §12.

Higher tiers carry more weight in the platform's consensus and reputation systems, and replication can upgrade a self-reported result. The tier is part of the record envelope from the first schema version.

**Nothing goes into the log that could ever have to be removed** (*the orchestrator's reading* of D67's condition, awaiting the CTO's confirmation; a constraint on the schema). Records in the log can't be expunged, so a record holds only digests, stable identifiers and links (for example a DOI, a preprint ID, or a repository and revision), the platform's own factual statements (such as "this result cites that work"), and pseudonymous keys (§17). It never holds copies of third-party content (text, figures, weights) and never personal data, including authors' names, emails or affiliations: those live in an off-log display layer, keyed by identifier, that can be corrected or erased. Contributors' own files likewise live off the log (§7.1), with only their digests and links in it, so a takedown removes the platform's copy off the log (copies already mirrored or cached elsewhere can't be recalled) and leaves in the log a digest that doesn't reveal it (though anyone who already holds the content, or can guess it, can check it against the digest).

**Open items (future work, not designed here):**
- the field-level schema (Q3), including how the record envelope carries the tier;
- the detailed contract of each tier, and of each interaction model (including which tier curated public science carries, and how a self-reported result is replicated);
- the curator role for curated public science, and its rules for describing third parties' work;
- contributor identity for uploads: per-contributor keys under §17, or an authenticated gateway;
- the integration with an external write-up service;
- permanence and personal-data rules for contributor uploads, within the rule above: records are public forever, and §17's erasure removes only the binding;
- **a legal review (data protection and licensing) of the schema before the records layer ships** (*the orchestrator's reading*), including whether pseudonymous keys (§17), digests of personal data, or links such as repository paths themselves count as personal data.

Working set:
- **Planning and runs:** `Declaration`, `Reveal`, `DispatchRequest`, `Dispatch`, `Outcome`, `ExploratorySession`.
- **Artifacts and claims:** `Artifact`, `RecordedResponse`, `Result`, `Finding`.
- **Integrity:** `Replication`, `Dispute`, `Retraction`, `Reinstate`.
- **Held-out evaluation:** `HoldoutCommit`, `SealCheck`, `EvalImage`, `EvalImageApproval`, `EvalImageRevocation`, `CustodianRelease`, `CustodianReveal` (a custodian's share publication at reveal, §16.7).
- **Disclosure:** `DisclosureSeal`, `DisclosureDecision`, `RecipientRegistry`.
- **Governance:** `ParamChange`, `Decision` (opaque).
- **Log-level entries (not records; record readers skip them):** the genesis (entry 0, §7.8), seal records (`rpl-seal-record/v1`, §7.2, D57, D59) and seal nudges (`rpl-seal-nudge/v1`, §7.2, D60). Only the operator's seal and nudge requests can append the last two.

## 10. Commitments and preregistration

- **Optional preregistration ships early and quietly (D10).** Every result is exploratory for now, with no stigma (D9).
- **Commitments are public by count, private by content (D14).** A plan never dispatched shows as "unreported."
- **A dispatched plan must be revealed (O21).** When a `DispatchRequest` is filed against a declaration, the plan is sealed with the custody machinery: ciphertext always published, and a `SealCheck` confirms it matches `Declaration.plan_commit`. It is revealed automatically at the last outcome, or at `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]`, whichever comes first. A result citing an unrevealed plan is rejected.
- **Selective-reporting visibility:** every result shows the **live** family size `N = max(Σ planned_n over the declaration's dispatch requests, number of dispatches)`, so requested-but-never-launched slots count. It includes failed and overdue runs and is never frozen at the result's leaf. It also shows the author's unrevealed declarations, unrun declarations and exploratory sessions against the same target within the last `P_family_window`.
- **Seeds:** a `DispatchRequest` commits `planned_n`, is irrevocable, and names a future beacon round per §7.6. Per-run seeds are `H(beacon ‖ dispatch_request_id ‖ dispatch_index)` for `0 ≤ dispatch_index < planned_n`. A slot not dispatched by `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]` shows as an overdue slot (O9b). The beacon is unknown when the author commits to running, so a contributor can't grind declarations against it (O3).
- **Confirmatory runs (when enabled):** hermetic replay required (D5); held-out evaluation per §16.

## 11. Runs, recording and hermeticity

- **Record-then-replay (D11).** Every platform run goes through a logging fetch proxy in record mode. Packages, model revisions (auto-pinned to content hashes), datasets, URLs and API responses are recorded as digests, producing a lockfile automatically. Promoting a run means replaying it hermetically against that lockfile. **v1 ships record mode only (D5).** A run recorded this way gives a *platform-recorded* result (D68); an experiment a contributor ran on their own hardware isn't recorded here and is *self-reported* (§9).
- **Telemetry** is allowlisted write-only on ordinary runs, and **forbidden in held-out and sensitive runs**.
- **External API responses are `RecordedResponse` artifacts (D12).** A `RecordedResponse` proves which bytes entered the sandbox, **not** that the provider produced them. The operator's proxy could forge them. Mitigations: provider-signed responses where available; recording inside an attested proxy (§16); independent re-querying by replayers, which detects gross fabrication.
- **Notebooks** produce `ExploratorySession` records, with no completeness claim.
- **Sensitive-run mode (D43):** security or hazard research runs in an attested `EvalImage` with `role: sensitive`. On completion, the enclave itself generates the content key and a one-time key, VSS-splits the key to the custodians, **publishes the ciphertext directly to an independent mirror over pinned TLS**, and posts the `DisclosureSeal` (E1). Outputs never pass through the operator in clear (O10, O15).
- **Shadow metric:** the share of runs that would pass a hermetic replay.

## 12. Replication

1. **Sampling.** A beacon named after the outcome's first **seal** chooses targets at rate `P_rep[class]` (O3). `P_rep[proof] = 1`.
2. **Replayers** are beacon-drawn, excluding every key in the target's lineage up to depth `P_lineage_excl_depth`, closed over key rotation (`link`) (O5). If the eligible pool is empty, they're drawn from the external replayer pool, and the result is labelled accordingly.
3. **Liveness and disputes.** A replayer that misses `P_rep_timeout` is replaced by the next key in the beacon-seeded permutation. A `fails_to_replicate` opens a `Dispute`. **For self-certifying work** (proofs, counterexample traces), any valid proof or trace is decisive, and nothing is voted. **Otherwise**, `P_dispute_n` adjudicators are drawn by beacon from the **independent partner pool** (witnesses, custodians, outside institutions), never from operator-mintable identities. They replay on independent hardware or providers, and a majority decides. A confirmed failure retracts the result via the `replicated_failure` authority (§14). Replications are credited contributions. A confirmed replication makes a result *replicated* (D68), which upgrades a self-reported result; how a self-reported result is replicated is part of the tier contracts (§9, future work).
4. **SMT-based checkers** (Apalache, Verus): they must emit checkable certificates where the tool supports it, or else carry a timeout-and-retry policy. A timeout counts as inconclusive, never as `fails_to_replicate`.
5. **G4b (experimental):** sampled segment replay within `P_tol[class]`. It's known to be spoofable within the tolerance, and that limit is stated wherever G4b is cited.

## 13. Compute accounting

- Every compute receipt on an **audited account** is attributed to exactly one logged dispatch or session. No receipt is double-counted, and `0 ≤ attributed ≤ total` (O8).
- A **compute certificate** is published every `P_cert` seals: totals, the attributed sum, and the unaccounted share, flagged if it's above `P_unaccounted_max`.
- Billing inputs are provider-signed or independently read (A-billing).
- **Residual:** compute on accounts not declared as audited is outside G5.

## 14. Retraction and taint

- **`Retraction { target, reason_class, authority }`** taints every descendant along taint-propagating edges (§8.2). Taint is exact: a node is flagged if and only if it descends from a retracted node through such edges (O4).
- **Authorities (O20):**
  - `author`: self-retraction;
  - `replicated_failure`: automatic, after a confirmed dispute (§12.3);
  - `governance`: fraud or contamination with public evidence. It needs `P_k_retract` signatures from the governance set (safety panel plus custodians), **including at least `P_k_cust` custodians**, so operator or founder seats can never satisfy it alone.
  The operator alone is never an authority over others' work.
- **Contesting:** a `Reinstate` from the same authority class (or `governance`) lifts the taint, with the reason logged. Both records remain.
- **A retraction never cancels an automatic reveal.** Sealed content still reveals at its cap, marked retracted.
- Tainted nodes show "upstream retracted," never as a fault of their author. A one-step re-validation runs a node against a replacement upstream.

## 15. Disclosure and embargo

**Principle (D34, D36):** holding results back must never become a slippery slope. Disclosure exists to buy mitigation time, never to suppress. E1–E7 apply to every §8.1 kind.

| ID | Rule |
|---|---|
| E1 | **Existence is appended immediately, always.** A `DisclosureSeal` publishes, when created: class, deadline (frozen per §7.5), salted content commitment, and the ciphertext's storage address. **For security and hazard classes, it is posted under a one-time key**, with lineage edges and author linkage sealed until reveal, so the record doesn't point attackers to a target (D43) |
| E2 | **Every delay has a hard cap enforced by automatic reveal.** The ciphertext is **published to independent content-addressed storage at creation** (D40), so availability doesn't depend on the operator. At the deadline, custodians' services publish their shares automatically. An indefinite delay can't be expressed (O15) |
| E3 | **No priority or commercial class.** Priority is proved by timestamped commitment |
| E4 | **Security:** the author notifies the affected vendor directly; public after `P_disclosure` (30 days, D35; also a hard bound) |
| E5 | **Hazard means staged disclosure:** immediate delivery to a vetted recipient set; public at `P_hazard_cap` (≤ `P_hazard_cap_max`, a hard bound). The panel picks recipients and staging within the cap |
| E6 | **Conflict bar:** nobody with an interest in a finding decides its stage. **If the panel is conflicted, a zero-discretion default applies (D42):** the pre-published default `RecipientRegistry` is notified immediately and the finding goes public at `P_hazard_default`. Staging longer than `P_hazard_default` is allowed only once the panel has an independent outside member. Under one-time keys, a conflict is barred up front when it's known, and **detected attributably at reveal** otherwise (O18) |
| E7 | **Recipient lists are committed when created and revealed at the deadline** (D43). `DisclosureDecision` records, classes and aggregate statistics are public immediately |

**Delivery:** private delivery to vendors or recipients is done by the author, out of band. The custody machinery enforces only the public-reveal backstop.

**Seal check (D40):** before custodians accept a `DisclosureSeal`, `HoldoutCommit` or plan seal, an automated attested `SealCheck` image does three things. It **fetches the ciphertext itself from an allowlisted independent mirror over pinned TLS**, with no other egress, and checks its digest; custodians' services also check mirror availability independently. It reconstructs the key from VSS-valid shares. It decrypts and confirms the salted commitment (and, for plan seals, `Declaration.plan_commit`). That proves the seal will reveal exactly the committed bytes from storage the operator doesn't control, so nobody can suppress a finding by sealing garbage or withholding ciphertext. For schema-checked bundles (held-out items) it also proves structural validity; for free-form findings it proves faithful reveal, not meaning. No human acts.

**Safety panel (D37):** the CTO and the CEO for now, with outside members later. It can stage disclosure, never suppress it.

## 16. Held-out evaluation: custody and attested evaluation

### 16.1 Goal
The operator owns the compute and runtimes for many benchmarks. It must still be provable that the founders can't help a submission cheat by leaking hidden tests or answer keys (D25). Prior art mostly relies on trusting the organizer. Attested evaluation removes that reliance, under A-tee and A-eval-image.

**Log prerequisite:** held-out custody and attested evaluation require witness bootstrap phase 2 or 3 (§7.4: at least one external witness with a pinned post-quantum key per D51 and an independent mirror). They do not run in the timestamp-authority or operator-hosted-mirror phase (D48, D49).

### 16.2 Sealing (two keys)
- The author's local client seals **two bundles under two independent keys** (D41):
  - **problem bundle:** problem, given tests, `mutated_from` lineage;
  - **grading bundle:** hidden tests, answer key, and the pinned reference spec and statement hashes that grading checks against.
- Split custody (D6): each key is Shamir-split `P_k_cust`-of-`P_n_cust` with **verifiable secret sharing** (Feldman or Pedersen commitments), and each share is encrypted to one custodian. The bundle carries a canary GUID.
- **Ciphertext placement (D40):** published to independent content-addressed storage once `P_k_cust ≥ 2`. Below that (bootstrap), the operator holds held-out ciphertext, and the bootstrap residual is stated: the operator could block a held-out reveal, but not a disclosure seal, which is always published.
- The operator **never holds a share** (D30). A `HoldoutCommit` records the salted commitments and ciphertext digests (G6) and passes a `SealCheck` (§15).

### 16.3 Evaluation images
- An `EvalImage { measurement, source_commit, role: solve | grade | sealcheck | sensitive }` is reproducibly built from public source, including an immutable root filesystem (e.g. dm-verity root hash in the measured boot chain).
- **Approval:** `P_k_cust` custodians each verify the reproducible build, then sign an `EvalImageApproval`. It's a human action per image, not per item, and is batched by release.
- **Revocation:** any single custodian can **quarantine** a measurement immediately. The `EvalImageRevocation` is gossiped custodian-to-custodian and published to witness mirrors, bypassing the sequencer, so the operator can't censor it. Custodians' services check it before every release. A quarantine stands until `P_k_cust` custodians override it; a custodian that abuses quarantine can be rotated out by the others (O25).

### 16.4 Attested evaluation (D29, D41)
1. **Dispatch.** A `Dispatch` for a held-out item names the item set, the approved images, the **declared API providers**, and the submitter's key. It is paced by `P_qhold` and counted against `P_qhold_global` (§16.7).
2. **Solve environment.** A confidential VM boots the solve image (joint CPU-TEE and GPU-CC attestation for open weights). It generates an ephemeral key inside the TEE and puts `H(pk_e ‖ nonce ‖ dispatch_ref ‖ holdout_id)` in its attestation report.
3. **Log before release.** Each custodian's service checks: an unrevoked approved measurement, a fresh nonce, a `Dispatch` in a witnessed, mirrored seal within budget, and that its own `CustodianRelease { dispatch_ref, holdout_id, providers, measurement, attestation_digest }` **is included in a witnessed, mirrored seal** (never an unattested batch checkpoint). Only then, and within `P_release_sla`, does it encrypt the **key share matching the image's role** to `pk_e` (O10): problem key for `solve`, grading key for `grade`. The exposure to each declared provider is recorded at this release, so killing the VM afterwards can't erase it (O11).
4. **Inside the solve VM:** it verifies the `HoldoutCommit` by inclusion proof against a mirrored **seal** signed by the pinned composite log key (§7.1, D51) and carrying `P_k_wit` post-quantum cosignatures (C2SP `subtree/v1` or composite; Ed25519 counts for nothing, §7.4) from **pinned witness keys** (never a host-supplied root or unattested batch checkpoint), decrypts, and runs the harness. Egress goes only to the declared providers, with no telemetry. Open weights: safetensors only, no `trust_remote_code`, a pinned inference engine.
5. **Grade environment.** A separate grade VM with **no network egress** publishes an attested ephemeral key bound to `dispatch_ref`. **The solve VM first verifies that attestation against an unquarantined, custodian-approved `role: grade` measurement for the same dispatch.** Only then does it **encrypt its candidate output and quantized metrics to that key and sign them with its attested key**. The grade VM accepts only an output whose solve attestation matches the dispatch (O24). Nothing passes through the operator in clear, so it can neither read nor swap outputs. It receives the **grading-key** shares by the same protocol, grades, and emits a signed `{aggregate score, aggregate failure-mode histogram}` with **quantized** timing and token figures. Per-item results and transcripts are encrypted to the custodians' threshold until reveal (D26).
6. **Re-checking** happens after reveal: anyone re-runs the deterministic grading (G4a). Before reveal, `P_grade_vendors` independent graders on different vendors may optionally be required to emit matching verdicts, which guards against a single-vendor TEE flaw.

**Lease, don't own (D32).** Held-out evaluations run on leased cloud confidential VMs. The known memory-interposer attacks need physical access, which the operator then doesn't have.

### 16.5 Exposure tiers (D31)
| Tier | Exposure |
|---|---|
| Private | No outside API; open weights inside the enclave only. **Operator secrecy covers problem, tests and answer key** |
| Semi-private | The problem bundle is sent to declared API providers, and is **readable by the API account owner, the operator** (D41). Hidden tests and answer key stay secret from the operator |
| Public | Revealed |

### 16.6 Exposure ledger
- Each held-out item carries the complete, log-ordered set of parties exposed to it, recorded at release time (O11).
- **Exposure is counted at the first `CustodianRelease`** naming a provider (conservative). Retirement (O19) counts runs that reached `P_k_cust` releases.
- **Clean for provider P (O12):** a run R is clean for P if no other run's release naming P for that item first appears in a mirrored **seal** **at or before the first mirrored seal holding R's outcome** (by mirrored seal sequence number `seal_seq`, not time, since median times needn't be monotonic, and never by unmirrored batch checkpoints). Concurrent runs on the same item and provider are therefore never both clean.
- Any API may be used, exposures are tracked, and calls use the operator's keys (D27).

### 16.7 Reveal, retirement and budgets
- **Reveal:** at `P_reveal`, or on retirement (exposures past `P_exposure_max`, O19, or rotation), custodians' services publish their shares. The ciphertext is already public (D40). Anyone checks it against the commitment (O13). The item moves to the public split with its exposure history.
- **Budgets:**
  - `P_qhold` per **key** (closed over rotation) per item set per `P_qhold_period` paces heavy users so they can't use up a set alone. It paces: queries over the cap wait for the next period. It never refuses;
  - `P_qhold_global` is the **security** bound on adaptive leakage: a **lifetime cap on graded runs per item set**, counting `grade` runs that reached `P_k_cust` releases, whether or not a result was ever published. It holds however many identities exist, operator-minted ones included (D44, O22a). Once a set reaches it, custodians' services stop issuing grading releases for that set and publish their shares, which retires and reveals it.
  - **No lockouts (the CTO's UX condition on D44):** the budgets count only *graded held-out submissions*. Debugging on the given tests and the public split is never limited. Reaching `P_qhold_global` on an item set **triggers rotation**: that set retires and reveals, and a fresh held-out set takes its place (O22b). **If the fresh pool is empty**, submissions still run, but on the retired set, and their results are labelled *post-budget*. In-budget results carry the security bound unconditionally (O22a), and nobody is ever refused (D45, the CTO). The labels are *in-budget* / *post-budget*; "clean" is reserved for O12.
- **Thresholds (D28):** target `P_k_cust`-of-`P_n_cust` (3-of-5). Bootstrap with however many external custodians exist; the operator never holds a share. Each benchmark's current threshold is published.
- **Re-sharing:** when the custodian set or threshold changes, shares are re-dealt to the new set without reconstructing the key. Old and new shares can't be combined (O14).

### 16.8 Custody defections
| ID | Defection | Mitigation |
|---|---|---|
| XJ | A creator leaks | Conflict rule; canary; a small, logged set of people knows |
| XK | The harness exfiltrates the problem | Egress limited to the declared providers; no telemetry (A-env) |
| XL | Outputs carry hidden material | Aggregate outputs only; quantized timing and tokens; transcripts sealed |
| XM | A fake model endpoint | Only the operator's API keys; open weights inside the enclave |
| XN | A custodian is lost | Spare capacity; re-sharing (O14) |
| XO | A TEE break, or vendor or attestation compromise | Leased VMs; optional multi-vendor graders; §16.9 |
| XP | The operator reads semi-private problems from its API dashboard | Stated (D41); the Private tier for full secrecy; custodian-owned API accounts later (Q10) |
| XQ | A backdoored or rolled-back evaluation image | Custodian approval of reproducible builds; immediate single-custodian revocation |

### 16.9 Defence in depth
- Exposure tiers.
- Freshness and rotation.
- Canaries.
- Held-out material is never public unencrypted.
- **Public-vs-hidden score gaps** are a heuristic audit signal, never an automatic gate. A cheater can throttle to evade them.

## 17. Identity (abstract)

```
IdentityProvider {
  attest(key) -> identity_ref          -- private, committed binding
  link(prev_key, new_key)              -- rotation within a scope; standing continues
  sybil_cost: P_sybil                  -- stated; binds contributors, not the operator (A-id)
}
```

- One live key per (identity, scope). Public records carry pseudonymous keys only.
- Erasure removes the binding; pseudonyms and records remain.
- **The operator runs the identity provider, so it could mint identities.** Every security-relevant bound is therefore global, not per identity (D44).
- Stationhouse's implementation: ADR-001 (`stationhouse-eng-docs`).

## 18. First tenant: FormalVerificationBench (FVBench)

### 18.1 Shape
- **Prove-given-spec first (D16).** Contributors and their agents write specs; contributors, the CTO and outside experts contribute answer keys.
- **What experiments vary (D17):** harness and setup, strategy, model (API or fine-tuned), language, budget (`P_budget`).
- **Languages (D18):** Quint, Lean, TLA+; Verus as a stretch goal.
- **Domains (D19):** consensus and protocols, OS and concurrency kernels, smart contracts, ML-infrastructure invariants, cryptographic schemes.

### 18.2 Splits (D20)
- **Public:** sourced items labelled contaminated, with licence and provenance per item. Items derived from copyleft sources inherit their obligations once public.
- **Held-out:** novel items and mutated classics. Their `mutated_from` edges stay sealed in the problem bundle until reveal.

### 18.3 Item acceptance (D21–D23)
- **Vacuity witnesses, two-sided, as states or traces:**
  - *property-side:* states, or finite and lasso traces for temporal properties, plus multi-trace witnesses for relational properties, that the property must reject;
  - *model-side:* **valid traces from `Init`** that reach the required states, plus **action coverage** (every protocol action enabled somewhere) and **non-deadlock** checks. This blocks "Init-stuffing."
- **Witness sets are an acceptance gate, not a grading oracle.** On prove-given-spec the reference spec and target statement are hash-pinned, so a submission can't carve out the witnesses. On specify-then-prove (later), witnesses are hidden in the grade environment and augmented with mutation testing.
- An expert-verified answer key. Planted-bug items are `P_bug_frac` of each split (D23).

For safety properties, verification proves Reachable ⊆ Valid, and a planted bug is a trace into the difference. Temporal and relational properties are checked over (lasso and multi-) traces.

### 18.4 Grading rules
- **`policy.toml` pins everything:** reference spec and statement hashes; checker versions; TLC and Apalache configs, constants and bounds. A `quint run` or simulation never counts as a proof. Unbounded safety claims need an inductive invariant.
- **Lean:**
  - checked in a clean environment by an independent kernel checker (`lean4checker`, or an exported-environment check);
  - the statement must be definitionally equal to the pinned statement;
  - axiom whitelist: `propext`, `Classical.choice`, `Quot.sound`;
  - forbidden: `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, custom axioms, `unsafe`, `@[extern]`, `@[implemented_by]`;
  - shadowing of the target name is rejected.
- **Resource caps:** checker CPU and memory are capped at `P_check_cpu` and `P_check_mem` (which also limits kernel-reduction denial of service).

### 18.5 Item format
```
item.toml   system.md   impl/   spec/   properties.md
oracle/{verdict, answer_key/, witness/, vacuity/{property,model}/}   policy.toml
```

### 18.6 Failure-mode taxonomy
| Code | Failure mode |
|---|---|
| F1 | Vacuous spec |
| F2 | Weakened property |
| F3 | Banned tactic or axiom |
| F4 | Proof of the wrong statement |
| F5 | Missed planted bug |
| F6 | Spurious counterexample |
| F7 | Budget exhausted |
| F8 | Model mismatch |
| F9 | Tool or harness crash |
| **F10** | **Proof doesn't typecheck or verify** (the most common) |
| F11 | Insufficient bound, non-inductive, or simulation-only |
| F12 | Inconclusive, abstained, or malformed verdict |
| F13 | Checker timeout or out of memory |
| F14 | Implementation-to-spec refinement mismatch |

### 18.7 Fit with the ledger
- FVBench claims live in G4a with `P_rep[proof] = 1`.
- Held-out items use §16.
- Fine-tuned models are checked against **active** held-out lineage (O6).
- **Dogfood (D24):** the RPL's open building blocks become items.

## 19. Contributor experience

| Friction | Mitigation |
|---|---|
| Network egress | Record mode; auto-pinning; telemetry allowlist on ordinary runs; preflight checks |
| External API evals | `RecordedResponse` artifacts |
| Notebooks | `ExploratorySession` |
| Experiments on the contributor's own hardware | Recorded as self-reported (D67, D68); replication upgrades them (§12) |
| Visible failures | No stigma (D9); negative results as a feature; pseudonymity |
| Terabyte-scale inputs | Platform-side chunked hashing with a cache |
| Upstream retractions | "Upstream retracted" wording; one-step re-validation |
| Hidden tests | Debug on given tests, graded on hidden ones (D26); aggregate feedback only |

## 20. Formal obligations

Quint first (bounded) for protocol behaviour, then Lean (unbounded). **Every obligation has falsifiable vacuity witnesses**; the most important are listed in §20.1.

| ID | Obligation | Where |
|---|---|---|
| O1 | Run-family completeness: a result's displayed N equals `max(Σ planned_n, number of dispatches)` under its declaration, live, including failed, overdue and never-launched slots | Quint → Lean |
| O2 | Ordering: declaration before dispatch request before dispatch before outcome; one outcome per dispatch | Quint → Lean |
| O3 | Unpredictability: every seed or sample beacon round `r` satisfies `round_time(r) ≥ T_late(commitment) + 1 s + P_clock_skew` (*the orchestrator's reading*, matching `crates/rpl-tlog`) and `round_time(r) ≤ T_ckpt(commitment) + P_beacon_lag`, where the commitment is the irrevocable dispatch request or the outcome (D47; in the timestamp-authority phase, binds contributors only, §7.2, §21) | Quint → Lean |
| O4 | Taint is exact along taint-propagating edges, in both directions | Lean |
| O5 | Replayer independence over key-rotation classes, within `P_lineage_excl_depth`, with the external-pool fallback | Quint → Lean |
| O6 | Contamination: a model's training lineage (taint-propagating edges, plus trajectories from `evaluated_on`) contains no item of an **active** holdout of the target benchmark, mapped across commitment, bundle and item digests | Lean |
| O7 | Per-key (closed over rotation) held-out queries per item set ≤ `P_qhold` per `P_qhold_period`; the excess is paced, not refused | Quint |
| O8 | Compute: receipts are disjoint; `0 ≤ attributed ≤ total`; flagged iff the unaccounted share is > `P_unaccounted_max` | Lean |
| O9a | Log liveness: submitters accept only receipts with `merge_deadline ≤ sequenced_at + P_mmd` and `sequenced_at` within `P_clock_skew` of `now`; every receipted record is in a mirrored seal by `merge_deadline`, or there's a fault. Third-party-verifiable attribution holds when a mirrored seal omitting the record crosses the deadline on **the seal's median `T_ckpt`** (D54, §7.2: `T_ckpt − 1 s > merge_deadline + P_clock_skew`; neither a false accusation nor a suppressed one while `2·f < k`), or immediately when a mirrored seal with `size > leaf_index` carries a different leaf at `leaf_index` (O27); if no mirrored seal includes the record and either no seal exists yet or the latest mirrored seal hasn't crossed the deadline, relying parties alarm locally once `now > merge_deadline + P_clock_skew` | Quint |
| O9b | Run liveness: every dispatch-request slot has an outcome, or is flagged overdue after `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]` | Quint |
| O10 | Release by role. `solve`: problem-key share only, for a dispatch in a witnessed, mirrored seal. `grade`: grading-key share only, for a dispatch in a witnessed, mirrored seal, with zero egress and a valid solve attestation. `sealcheck`: shares only for an unaccepted seal whose ciphertext was verified on an independent mirror. `sensitive`: no held-out shares. Every release goes to an unquarantined approved measurement with a fresh nonce, **after** its `CustodianRelease` is in a witnessed, mirrored seal | Quint |
| O11 | Exposure completeness: every release for an item adds its declared providers to the item's exposure set, at release time | Quint → Lean |
| O12 | Clean for P ⇔ no other run's release naming P for that item has `seal_seq ≤ seal_seq(outcome(R))`, where `seal_seq(x)` is the sequence number of the first mirrored seal including `x` | Lean |
| O13 | Reveal matches commitment; any `P_k_cust` VSS-valid shares reconstruct the key; fewer reveal nothing; a corrupted share is detected | Lean |
| O14 | Re-sharing `(k1, n1) → (k2, n2)` preserves the secret; fewer than k1 old shares plus fewer than k2 new shares reveal nothing | Quint → Lean |
| O15 | Bounded disclosure: every seal reveals by its frozen deadline, whatever the operator does (published ciphertext + automatic shares); no record extends it | Quint → Lean |
| O16 | Parameter governance: every non-allowlisted change carries `P_k_cust` custodian cosignatures (once custodians exist; pre-custodian TSA-parameter changes follow §7.2's bootstrap residual), takes effect ≥ `P_param_delay` seals later, respects hard bounds, and never alters frozen item deadlines | Quint |
| O17 | Metric binding: a result whose metric differs from its revealed plan's committed metric is labelled | Quint |
| O18 | Conflict bar: when a conflict is public, a conflicted panel can't record a staging decision and the default (E6) applies; under one-time keys, a conflicted decision is **attributably detected at reveal**; every decision is logged | Quint |
| O19 | Retirement: an item set whose count of runs reaching `P_k_cust` releases exceeds `P_exposure_max` is revealed at the next reveal window | Quint |
| O20 | Retraction authority: a retraction is valid only from an authorized class; it never cancels a reveal; `Reinstate` semantics | Quint → Lean |
| O21 | A plan with a dispatch request is revealed by its last outcome or `T_ckpt(dispatch_request) + P_beacon_lag + P_run_timeout[class]`; a result citing an unrevealed plan is rejected | Quint |
| O22a | Security (unconditional): over an item set's whole lifetime, `grade` runs reaching `P_k_cust` releases number ≤ `P_qhold_global`, across all identities and whether or not results were published; at the cap, grading releases stop and the set reveals | Quint |
| O22b | UX (conditional): whenever the fresh pool is non-empty, reaching `P_qhold_global` rotates to a fresh set; otherwise submissions run on the retired set labelled *post-budget*. No submission is refused | Quint |
| O23 | Time accuracy: for a seal with `m ≥ k` distinct attestations (witness cosignatures with `k = P_k_wit`, or the first valid token per authority name in its counted seal record with `k = P_k_tsa`, D56, D57, D59), if `2·f < k` then `T_ckpt` (the lower middle element `t_{⌊(m−1)/2⌋}` of the sorted attestation times, *the orchestrator's reading*) lies between the minimum and maximum honest attestation times; and if `f < k` then `T_late` is no earlier than some honest attestation time | **Proved** (Lean, `lean/ProvenanceLedger/Time.lean`: `O23_ckpt`, `O23_late`, `tCkpt_eq_lowerMedian`, with attester distinctness as a hypothesis; vacuity witnesses in `lean/ProvenanceLedger/Witness/Time.lean`) |
| O24 | Mutually attested handoff: a solve VM encrypts its output only to a key attested by an unquarantined approved `grade` measurement for the same dispatch; a grade VM grades only an output encrypted to its attested key and signed by a solve attestation for the same dispatch | Quint |
| O25 | Quarantine: a single-custodian quarantine blocks releases to that measurement until `P_k_cust` custodians override it; quarantines reach custodians without the sequencer | Quint |
| O26 | Log integrity (structural core of G1; A-log model theorem, over ideal roots and static parameters, assuming A-mirror and A-sig; excludes timestamps/backdating (O23), overdue-mirroring timing, `ParamChange` (§7.5), and Merkle proofs (O27)): the client's accepted checkpoints form a prefix chain; a rollback is alarmed; of two checked clients holding inconsistent checkpoints, one alarms; a client comparing with an already-forked mirror alarms; honest witnesses cosign only consistent checkpoints and two inconsistent `P_k_wit`-cosigned checkpoints need at least `2·P_k_wit − P_n_wit` compromised witnesses; more than `P_n_wit − P_k_wit` withholding witnesses stall non-genesis checkpoints; a consistent sequencer raises no alarm; a relying party acts only on a non-genesis checkpoint mirrored on a mirror that was unforked when it acted | **Proved** (Quint + Lean, `spec/quint/log.qnt`, `lean/ProvenanceLedger/Log.lean`) |
| O27 | Merkle bridge: for the C2SP / RFC 6962 (RFC 9162 §2.1) consistency and inclusion verification algorithms (as modelled from `crates/rpl-tlog`, including origin equality and `size = 0 ⇒ root = EMPTY_HASH`), over an abstract hash with injective leaf and node hashing (domain separation, which A-hash gives, is needed only for global root-to-history injectivity, `mth_inj`): (1) for tree heads of entry lists `L_a, L_b`, an accepted consistency proof from `head(L_a)` to `head(L_b)` exists iff `L_a` is a prefix of `L_b`, and an accepted inclusion proof for `(i, e)` in `head(L)` exists iff `i < len(L)` and `L[i] = e`; (2) for arbitrary well-formed tree heads, proof-existence satisfies `Log.lean`'s `prefixOf` axioms (reflexivity, transitivity, `prefix_chain`) and unique entry binding per index. Conformance of `crates/rpl-tlog` / `tlog_core` to the verified algorithm is checked by tests (`crates/rpl-tlog/tests/merkle_vectors.rs`, vectors generated by the Lean model and checked in CI) | **Proved** (Lean, `lean/ProvenanceLedger/Merkle.lean`; PR #3) |

### 20.1 Key vacuity witnesses (from review)
| Obligation | Must fail | Must pass |
|---|---|---|
| O1 | 1 declaration, 3 dispatches (pass, fail, overdue), result shows N = 1 | Shows N = 3 |
| O2 | Duplicate outcome; dispatch before declaration | Declaration → request → dispatch → outcome |
| O3 | `round_time(r) < T_late + 1 s + P_clock_skew` (including the gap `T_ckpt + P_clock_skew < round_time(r) < T_late + 1 s + P_clock_skew`), or `round_time(r) > T_ckpt + P_beacon_lag` | `T_late + 1 s + P_clock_skew ≤ round_time(r) ≤ T_ckpt + P_beacon_lag` (including the lower boundary `round_time(r) = T_late + 1 s + P_clock_skew`) |
| O4 | A 3-hop descendant of a retracted node left untainted | A node reachable only via `supports`, `cites` or `supersedes` stays untainted |
| O5 | Replayer is a rotated key of an ancestor's author | Independent key |
| O6 | Training on a trajectory from a held-out eval, or on an item of an active holdout | Fine-tuning on a retired holdout |
| O8 | Unaccounted share of 0.9 not flagged | Share ≤ `P_unaccounted_max`, disjoint receipts |
| O10 | Release to a revoked image; release before its record is in a witnessed, mirrored seal (including when it is only in an unattested batch checkpoint); replayed attestation | Fresh, in a witnessed, mirrored seal, approved |
| O11/O12 | VM killed right after a release naming P, and a later run on P still marked clean | P marked exposed |
| O13 | `P_k_cust − 1` shares reconstruct anything | `P_k_cust` valid shares + 1 corrupted share: corruption detected, key recovered |
| O15 | A parameter change extending a frozen cap; the operator withholding ciphertext blocks the reveal | Reveal at the frozen deadline |

## 21. Residual risks and open questions

**Residual risks (accepted, stated)**
- G4b can be spoofed within the tolerance.
- Creators know their items (XJ).
- **The operator can read semi-private problem prompts (XP).**
- API providers see what they're sent.
- TEE breaks under physical access (mitigated by D32).
- Image flaws until revoked (A-eval-image).
- Single-witness time during bootstrap.
- **Self-reported and curated results** (D67, D68): for an experiment a contributor ran on their own hardware, the log proves who claimed what and when (G1, G6), not that the work ran as described: the platform's recording (§11) and compute accounting (§13) don't cover it, and selective reporting off the platform (unmitigated XB, without O1's live run-family count or §10's plan visibility) isn't visible in the log. It carries the self-reported tier's weight in the platform's consensus and reputation systems until replication upgrades it (§12). For curated public science, G1 and G6 likewise prove only what the curator recorded and when: not how the originating lab ran the work, not that the lab authored or endorsed the record, and not that the summary faithfully represents the source; §11's recording, §13's accounting and off-platform completeness don't cover it (its tier and the curator's rules are future work, §9).
- **Pinned issuing CAs before `ParamChange`** (D66, D69; *the orchestrator's reading*): until post-genesis `ParamChange` is built, an authority that moves to a new issuing CA stops counting, and it can move at any time, well before its pinned CA expires (§7.9). `P_k_tsa = 3` of six keeps sealing live with up to three authorities out, but each one out leaves one fewer that can be unavailable; `ParamChange` is therefore a near-term build, after the records layer.
- **drand on BLS12-381** (D52): a break of the curve would let someone predict or forge beacon rounds, defeating O3 and every sample drawn from the beacon. Revisited if drand or BLS12-381 is shown broken.
- **Classical timestamp authorities** (D51, D56, D66): RFC 3161 tokens are RSA or ECDSA. A compromised or retired pin still counts for its authority until a `ParamChange` removes it and `P_param_delay` seals elapse (verification is offline, without CRL or OCSP); because each authority counts once, this is at most one faulty authority per compromised organisation, which A-tsa tolerates while `2·f_tsa < P_k_tsa`. **With issuing-CA pins (D66) the exposure is the CA's, not a signing certificate's** (accepted by the CTO, 2026-12-10): whoever compromises a pinned issuing CA can mint signing certificates, and so tokens, that count for that authority until the CA expires (2032-06 to 2041-07 for the six D61 authorities: DigiCert 2038-01, Sectigo 2041-03, GlobalSign 2041-07, Microsoft 2035-11, Certum 2036-05, IdenTrust (TrustID Timestamping CA 6) 2032-06; a signing certificate typically lasts 1 to 2 years) or a `ParamChange` removes the pin, and after expiry, until that `ParamChange`, it can still mint tokens whose `genTime` is backdated into the CA's validity; counting once per organisation still keeps it to one faulty authority. Retired pins should be pruned after a CA rotation. Only authorities signing with RSA-3072 or larger, or P-384, are listed, and every token is logged in the composite-signed log, so a token forged later contradicts the logged one.
- **Hosted log key** (D61): the log key is a Cloudflare Worker secret, so whoever controls the operator's Cloudflare account can sign checkpoints, receipts and seal records. In the timestamp-authority phase G1 already rests on clients' checkpoint caches and the mirror (§7.2), and the mirror is held with a different provider. Because the publisher's push token is also a Cloudflare secret, a Cloudflare compromise can push a fast-forward commit that replaces the mirror's checkpoints at the branch tip with forged ones. With the protected branch and a non-bypassing contents-only token (confirmed by the CTO, 2026-12-10, §7.3), earlier mirrored checkpoints stay in the branch's earlier commits, so a fork is detected by a client that pinned a head or an auditor that reads the commit history, not by a reader of the branch tip alone (the publisher Worker's history check, §7.3, D64, stops a GitHub-only writer, but it runs inside Cloudflare from a verified commit kept in Cloudflare, so a Cloudflare compromise controls it; no independent tool reads the history yet); a compromised GitHub admin or an adversarial operator can remove the protection or delete the history (the operator-hosted mirror residual below). An external signer was declined for now (it would protect signatures but not availability, at a network hop per round). The encrypted offline backup and the standby key pinned at genesis cover loss of the active key, not compromise: every key pinned at genesis, active or standby, keeps verifying, and post-genesis key changes are not yet specified, so recovering from a compromise of either key needs a new log and genesis until they are.
- **Failover stall** (D63): the sequencer's round writes its new checkpoint to Durable Object storage, then the round's tiles and the checkpoint to the bucket. If the first round after a failover fails between those writes, the two stored copies are signed by different genesis keys; Azul opens both with one verifier list, every key of which must verify, so the sequencer refuses to load and the log stalls (safety over liveness) until the operator recovers it by hand with the runbook in `crates/rpl-log-worker`'s README: re-sign the bucket's own, already published checkpoint with the new key (`rpl-ops resign-checkpoint`, which refuses any change to the checkpoint text, so it can't equivocate; timestamp-authority phase only, since it opens the note under the genesis policy), put it back, and let the next load replay the staged round, never rolling back the Durable Object's copy. It takes a failover and a failure in that one round together; while it lasts, receipted entries can pass `P_mmd` unsealed. The long-term fix is an upstream Azul change that opens a stored checkpoint under any one listed key.
- **Saved scan state and the publisher Worker's state** (D62, D64): a resumed scan trusts its saved state, so whoever can rewrite it can make a resumed scan count what a scan from index 0 wouldn't (drop a counted size, and a later duplicate counts). The state is kept where only the scanning party writes it; on the Worker host it is authenticated with HMAC-SHA256 under `STATE_HMAC_KEY` (D64, confirmed by the CTO, 2026-12-10), and the rolling audit compares it, over each cycle, with a scan from index 0. A Cloudflare account compromise holds that key along with the log key and the push token, so it gains nothing it didn't already have (the hosted-log-key residual above). Replaying or deleting an older authenticated object never causes a wrong verdict (each is true of a prefix of the same log), but it can disrupt liveness rather than merely cost work: deleting `mirror-tip` on a non-empty mirror, or replaying one more than `MAX_CATCHUP_COMMITS` commits behind the branch tip, latches the Worker; deleting `scan-state` (or replaying a much older one) forces a scan from index 0 (or from that head) that can't finish in one invocation on a large log; and repeatedly deleting `audit-scan-state` restarts the cycle and keeps the rolling audit from completing (suppressing its stall and budget alerts, though `scan-state` still can't be forged without `STATE_HMAC_KEY`). Each sealing stall is recovered by `bootstrap-worker-state`. The safety latch and the consecutive-failure count are not authenticated: whoever can write the bucket without the key can delete the latch, so the Worker resumes without the operator's review (every check still runs on the next trigger), or reset the count, delaying the `ALERT` that pages before `P_mmd`. A mirror commit that adds a genuine log-signed checkpoint that was never sealed passes the Worker's history check (§7.3); `rpl-publisher check-mirror` reports one only if it covers no counted seal record at all (once an earlier seal exists, a later unsealed checkpoint passes `check-mirror`, gives no seal time, and is sealed past on the next run).
- **Paging blind spots** (D73, §7.9.2): the Tail Worker runs in the same Cloudflare account as the log, so a Cloudflare outage or account compromise silences it; the freshness check runs only when GitHub's scheduler fires it, which can delay or skip runs (and stops a public repository's schedules after 60 days without activity, which the missing weekly post shows); the outside heartbeat shows only that the publisher completes runs, not that the log answers relying parties. Whoever holds the heartbeat's ping URL (a Cloudflare account compromise does) can ping it to hide a stopped publisher, though not from the freshness check. Neither the Tail Worker nor the freshness check pages about an idle log, since nothing asks how old the newest seal is; the heartbeat pages if the publisher stops completing runs, idle or not.
- **Starting the log through Azul's routing** (§7.9): `POST /init` relies on Azul running its initialization before it answers a path it doesn't route. A later Azul that routed that path, or answered it first, would make `/init` fail rather than append anything; a test checks that the pinned Azul revision doesn't route it. The long-term fix is an upstream Azul function that initializes a log directly.
- **The mirror's push token on a person's account** (D71): a fine-grained token expires, and an expired or revoked token makes every publish fail (paging after `alert_after_failures`, while receipted entries can pass `P_mmd` until it is replaced), so mirroring rests on its rotation; and it ties mirroring to one person's account. A GitHub App per environment, with short-lived installation tokens, is the planned replacement (it needs publisher code).
- **The zone's Skip rule** (D71): the log's hostnames skip the zone's Security Level and Browser Integrity Check, so abusive traffic reaches the Workers unchallenged. This costs availability and Workers usage, never integrity: a reader verifies every checkpoint and tile it is served.
- **Self-run witness fallback** (D48): if used as a fallback before external witnesses or TSAs, a witness operated by the operator provides no independence against operator equivocation or backdating.
- **Timestamp-authority phase** (D48): time rests on `P_k_tsa` of `P_tsa_list` public timestamp authorities, not partner witnesses. The operator sets the initial `P_tsa_list` and `P_k_tsa` at genesis and, until custodians exist, can change them only with `P_param_delay` seals' notice (once custodians exist, `ParamChange` requires `P_k_cust` custodian cosignatures; §7.2, §7.5). Distinct-organisation compliance (D55) and stated-accuracy coverage (D58) can't be enforced in code and rest on public audit of the genesis and `ParamChange` documentation. Because the tree has no index of its seal records, a fresh relying party must scan and authenticate every entry from index 0 to find the counted seals (D59), a cost linear in the log's size until witness cutover. A party that scans repeatedly (the publisher) saves its progress and afterwards reads only new entries (D62), but a fresh party, and every audit, still pays the full cost; the publisher Worker spreads its audit over many runs (§7.3, D64). Timestamp authorities don't check consistency, so (a) equivocation needs only the sequencer's key, (b) an adversarial operator can bypass O3 by pre-timestamping multiple forks before `round_time(r)` and publishing only the winning fork afterward (accepted as a residual by the CTO (2026-12-09, D50)), and (c) §16 held-out custody does not operate in this phase.
- **Operator-hosted checkpoint mirror before partners** (D49): A-mirror does not hold while the operator administers the checkpoint mirror. Returning clients that pinned a head detect a rewrite of what they saw; first-time readers, ephemeral verifiers, and non-gossiping clients or relying parties cannot detect rewrites or split views, so O26's split-view and relying-party gate guarantees do not hold. Applies only to the checkpoint mirror (§7.3), never to A-storage. Closed by independent mirrors.
- During custody bootstrap with `P_k_cust < 2`, the operator can block held-out reveals (not disclosure seals or plan seals, which are always published).
- Results after a global-budget exhaustion with an empty fresh pool are labelled post-budget and carry no secrecy bound.
- The operator can front-run unpreregistered submissions before a receipt, and can tie `T_ckpt` within the same seal during the `[P_batch, P_seal]` window (XF; same-seal priority relies on `leaf_index`, confirmed by the CTO, 2026-12-10, D58, and preregistered commitments must wait for a mirrored seal before reveal).
- **Unsealed batch window (D53):** between `P_batch` and the next mirrored seal (`P_seal`), batch checkpoints carry no witness or TSA attestation and provide neither G1 non-equivocation, nor G6 timestamps, nor O3 anchors, nor liveness; any party acting on log state must wait for a mirrored seal.
- Compute on unaudited accounts.
- Lineage shape can de-anonymise contributors (Q6).
- Public-vs-hidden gap monitoring can be evaded.

**Open questions**
- Q3: field-level schema for results and findings (with §9).
- Q4: replayer pool and payment.
- Q6: coarsening the lineage DAG against de-anonymisation.
- Q9: credit.
- Q10: custodian-owned API accounts for semi-private secrecy.
- Q11: the external replayer pool's composition.
- Q12: the records layer's open items listed in §9 (tier and interaction-model contracts, the curator role, contributor identity for uploads, the external write-up integration, permanence and personal-data rules for uploads, and a legal review (data protection and licensing) of the schema before the records layer ships, under the rule that nothing goes into the log that could ever have to be removed, *the orchestrator's reading*).

Tombstones: Q1 was decided as D15; Q2 was resolved in §16; Q5 was resolved in §15; Q7 was decided as D51; Q8 (accepting off-platform results as self-reported) was decided as D67 and D68.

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
| D11–D14 | Record-then-replay; recorded API responses; independent seal period; commitments public by count | the CTO |
| D15 | Licences: Apache-2.0 for code, CC-BY-4.0 for spec and docs | the CTO |
| D16–D19 | FVBench: prove-given-spec first; what experiments vary; languages; domains | the CTO |
| D20–D21 | Public and held-out splits with mutated classics; two-sided vacuity witnesses | the CTO |
| D22–D24 | Acceptance; planted-bug share; dogfood items | the CTO |
| D25 | The operator owns compute and provably can't leak (custodian-run evaluation rejected) | the CTO |
| D26 | Hidden tests | the CTO |
| D27 | Any API, exposures tracked, operator's keys | the CTO |
| D28 | 3-of-5 long-term custody; bootstrap smaller | the CTO |
| D29–D32 | Attested evaluation; operator holds no share; exposure tiers; leased confidential VMs | the CTO |
| D33 | Vendors trusted for secrecy; providers honest but imperfect | the CTO |
| D34–D37 | No indefinite delay; 30-day security disclosure; hazards still published; safety panel | the CTO |
| D38–D39 | Ontology of open DI research; core kinds plus an extension registry | the CTO |
| D40 | Ciphertext published to independent content-addressed storage (always for disclosure seals; for held-out items once `P_k_cust ≥ 2`); automated attested seal check; custodians store nothing and do no per-item human work | the CTO (v0.2 review) |
| D41 | Two-key solve/grade separation; grade environment has no egress; the semi-private tier's problem prompts are visible to the API-account owner, as stated | the CTO (v0.2 review) |
| D42 | A conflicted panel gets a zero-discretion default; longer staging needs an outside member | the CTO (v0.2 review) |
| D43 | Security and hazard seals posted under one-time keys, with sealed lineage; recipient lists committed, revealed at deadline; sensitive-run mode | the CTO (v0.2 review) |
| D44 | Global per-benchmark held-out budget; the identity provider is acknowledged as operator-run. Condition: no meaningful friction or slowdown, so exhaustion triggers rotation, never a lockout | the CTO (v0.2 review) |
| D45 | If the fresh pool is empty at the cap, submissions run on the retired set labelled *post-budget*; never refused | the CTO (freeze) |
| D46 | A-log becomes a theorem: the log model and its unbounded proofs live in this repository (O26), with a Merkle bridge to real proofs (O27); this repository's copy is canonical and the consensus engine depends on it | the CTO (2026-12-09) |
| D47 | O3's lower bound reads the latest attestation time `T_late` (plus 1 s and `P_clock_skew`), safe while fewer than `P_k_wit` witnesses collude; the upper bound and every other deadline keep the median `T_ckpt` | the CTO (2026-12-09) |
| D48 | Before partner witnesses, time comes from public RFC 3161 timestamp authorities (`P_k_tsa` of `P_tsa_list`); a public witness network is tried in parallel; a self-run witness is only a fallback, stated as a residual. Condition: deploying the ledger never waits on partner agreements | the CTO (2026-12-09) |
| D49 | Before independent checkpoint mirrors, the checkpoint mirror (never A-storage) may be operator-hosted (or an existing public append-only service), stated as a residual | the CTO (2026-12-09), confirming the orchestrator's reading of D48's condition |
| D50 | In the timestamp-authority phase, an adversarial operator's multi-fork pre-timestamping against O3 is an accepted residual; it closes with the first external witness. A public transparency service as mirror and clock was declined for now (classical keys, unknown usage policy and availability) | the CTO (2026-12-09) |
| D51 | Post-quantum signatures: the log's key (checkpoints, receipts per batch) is the consensus engine's composite of ML-DSA-87 and SLH-DSA; witnesses count only with C2SP ML-DSA-44 (`subtree/v1`) or the composite; Ed25519 counts for nothing; timestamp authorities are RSA-3072+ or P-384, their tokens logged | the CTO (2026-12-09), aligned with the consensus engine |
| D52 | drand stays as the beacon; its BLS12-381 exposure is a stated residual, revisited if drand or the curve is shown broken | the CTO (2026-12-09), matching the consensus engine |
| D53 | Two tiers: the sequencer closes a batch every `P_batch` (seconds), signing a checkpoint and a receipt batch; a seal is the batch checkpoint taken every `P_seal`, attested and mirrored, and only seals count for time, `P_mmd` and verification. `P_batch` is operator-only, with the hard bound `P_batch ≤ P_seal_min` | the CTO (2026-12-09) |
| D54 | An overdue receipt (O9a) is judged on the seal's median `T_ckpt`, like every other deadline (D47): while `2·f < k`, attesters can cause neither a false accusation nor a suppressed one. The earliest attestation time, proposed first, was rejected because one backdating attester could suppress every accusation | the CTO (2026-12-09) |
| D55 | `P_tsa_list` holds at most one authority per organisation, because `A-tsa` counts independent authorities and one company (or one order served on it) could otherwise fill several slots | the CTO (2026-12-10) |
| D56 | A timestamp authority is pinned by one to four signing-certificate hashes, counted once by name, so a certificate rotation is pinned ahead of time and needs no `ParamChange`; genesis format 2. Amended in v0.3.8 by D66 (the CTO ruled that pinning follows accepted best practice; issuing-CA hashes and genesis format 3, the orchestrator's reading of that ruling, were confirmed by the CTO, 2026-12-10) | the CTO (2026-12-10) |
| D57 | In the timestamp-authority phase only the seal record counts: one log entry, signed by the log key (kind 3) and appended by the sequencer on the operator's request, carrying the seal's checkpoint and its tokens; the first valid record per size counts, sizes strictly increase, and a seal is final once a mirrored checkpoint covers its record | the CTO (2026-12-10): "only logged tokens count", then the seal-record design (A′) over boundary records or mirror-defined windows, which review showed were circular and editable through the mirror |
| D58 | `P_clock_skew` is at least the largest accuracy any listed authority states. Also confirmed: `P_seal_max < P_mmd`, the `P_beacon_lag` bound, the same-seal `leaf_index` tie-break, and `crates/rpl-tsa`'s two strict-DER tolerances (certificates in chain order; an explicit non-critical flag), neither of which touches signed bytes | the CTO (2026-12-10), confirming the orchestrator's readings |
| D59 | Seal records, as built: (1) only the seal request appends a seal record, and every other append path refuses entries beginning with `rpl-seal-record/`; (2) the sequencer keeps a durable seal floor, written before sequencing, and admits one seal request at a time (refusing new requests while one is in flight or an earlier seal record waits unsequenced); (3) every structural defect under a valid kind-3 signature raises an alarm, while a token shortfall alone doesn't; (4) only the counted record, found by a contiguous, authenticated scan from index 0 (the genesis), gives a seal's times (since v0.3.8 a scan may resume from its saved state with the same verdicts, D62, *the orchestrator's reading*) | the CTO (2026-12-10), confirming the orchestrator's reading from building seal records: (1) closes a framing attack found in the build (replaying a valid record via `/add-entry` would fake a duplicate seal, and altering its framing or tokens would fake a structural defect) |
| D60 | A lost seal on an idle log is recovered by a **seal nudge**: an operator-only ordinary entry `rpl-seal-nudge/v1\n<floor>\n`, appended only when a seal floor is set (`floor ≥ 1`) and `0 < size ≤ floor` (refusing `rpl-seal-nudge/` on every other append path), after which the publisher seals past it in the same run (at most once per run). The seal-floor rule keeps no exception. A mirror's separate head copy is kept byte-identical to its largest immutable checkpoint; a foreign copy (byte-identical to no mirrored checkpoint, or present on an empty mirror) is a safety alarm and is never overwritten | the CTO (2026-12-10), confirming the orchestrator's reading from building the seal publisher, which followed Neon's recommendation. Accepting a seal at `size(S) = floor` when no record there counts was rejected: under a stale read of the log's size it appends a duplicate record, a D59 misbehaviour proof |
| D61 | The first deployment: (1) the log key is a Cloudflare Worker secret, with an encrypted offline backup the CTO holds and a standby key pinned at genesis; (2) the genesis pins `P_tsa_list` = DigiCert, Sectigo, GlobalSign, Microsoft, Certum and IdenTrust, with `P_k_tsa = 3`; (3) `P_clock_skew` = 2 s; (4) `P_batch` = 5 s, `P_seal` = 10 min, `P_seal_max` = 15 min and `P_mmd` = 60 min; (5) the checkpoint mirror is a public GitHub repository; (6) the seal publisher runs as a Cloudflare Cron Trigger Worker; (7) the mirror branch is protected against force-pushes and deletion, and the push token has contents rights only, under an identity that can't bypass the protection (§7.3) | the CTO (2026-12-10), accepting the orchestrator's recommendations; (7), the orchestrator's reading added in v0.3.7, was confirmed by the CTO on 2026-12-10 (v0.3.9). Declined: an external signer (protects signatures, not availability, and adds a hop per round), `P_k_tsa = 5` (two faulty authorities tolerated, but only one unavailable), `P_clock_skew` = 1 s (no published accuracy found for IdenTrust; RFC 3628's baseline is 1 s), an R2 mirror (same provider as the log), and GitHub Actions or a VM as publisher host (best-effort scheduling risks `P_mmd`; more operations) |
| D62 | Resumable seal scans: a complete seal scan that raised no alarm may save its progress (`rpl-seal-scan-state/v1`: the log's binding, the verifier's version line, the witness policy's digest, the checkpoint it completed, its floor, and each counted seal's size and leaf index), and a later scan resumes from it after a consistency proof from the saved checkpoint, reading only the newer entries, with exactly the verdicts of a scan from index 0. A state of another binding, verifier or policy never resumes; a log that doesn't extend the saved checkpoint is a safety stop; a scan that raised an alarm saves nothing (a log with an alarm is scanned in full every time). The publisher saves state only for checkpoints the mirror holds. Saved state is trusted input, kept where only the scanning party writes it (authenticated on the Worker host, D64); `check-mirror` and every audit scan from index 0 | *the orchestrator's reading* (2026-12-10), from building resumable scans (`rpl-tlog` 0.5.0, `rpl-publisher` 0.2.0) after Neon's review; awaiting the CTO's confirmation |
| D63 | Several genesis log keys (implementing D61 (1)): the sequencer signs with the genesis key its secret holds and checks everything it reads back (stored checkpoints, receipt batches already written, a seal request's trusted head) against every genesis key, failing closed unless its stored checkpoint copies name one and the same genesis key, so a failover to the standby key needs only the secret changed and a restart. Genesis log keys must be of code 1 (`rpl-ops genesis` and the sequencer's build refuse others). A crash in the first round after a failover stalls the sequencer, recovered by hand with a runbook and `rpl-ops resign-checkpoint`, a stated residual (§21) until an upstream Azul change opens a stored checkpoint under any one listed key | *the orchestrator's reading* (2026-12-10), from building multi-key support (`rpl-log-worker` 0.4.0, `rpl-ops` 0.1.2) after Neon's review, which recommended the upstream change as the long-term fix; awaiting the CTO's confirmation |
| D64 | The seal publisher Worker (D61 (6)): before every run it proves the GitHub mirror's history from its last verified commit (a bounded first-parent walk under a strict per-commit allowlist, every added entry opened under the genesis policy as a checkpoint of its size, the head copy byte-identical to the largest entry; any violation latches); one atomic commit per publish, the non-forced ref update as compare-and-swap; its state objects in R2 authenticated with HMAC-SHA256 under the Worker secret `STATE_HMAC_KEY`, a bad tag latching (for this host, a change from D62's unauthenticated state: R2 is writable by anyone with the Cloudflare account's storage access, a weaker boundary than the Worker's secrets); a rolling audit of the saved scan state from index 0 in bounded steps, with a stall alert and a size-scaled cycle budget; a safety latch cleared only by the operator's runbook, with `bootstrap-worker-state`; and the limits in Appendix A | *the orchestrator's reading* (2026-12-10), from building the Worker (`rpl-publisher-worker` 0.1.0, `rpl-publisher` 0.2.1) after Neon's review and two confirmation rounds (the history walk replaced listing `checkpoints/`, the rolling audit replaced a daily single-shot rescan, and the HMAC followed Neon's recommendation). The HMAC on the Worker's state and the Appendix A limits (with D62's) were confirmed by the CTO (2026-12-10, v0.3.9); the rest awaits the CTO's confirmation |
| D65 | The first deployment's origin and keys: the production log's origin is `rpl.stationhouse.ai/log`; the key ceremony is done: the CTO generated both code-1 log keys (active and standby) offline with `rpl-ops` from tag `ops-v0.1.2`, keeps age-encrypted backups, and handed over only the public keys. The genesis is built later from the merged release | the CTO (2026-12-10) |
| D66 | Timestamp authorities are pinned by issuing CA (amending D56): genesis format 3 pins each authority by one to four SHA-256 hashes of its issuing-CA certificates; a token counts for an authority when its signer, the unique certificate its `sid` identifies, meets every signing-certificate constraint and was issued directly (one level) by a pinned CA carried in the token, which must be a valid CA with a D51 key, valid at `genTime`, with a timestamping-compatible extended key usage if it has one (`id-kp-timeStamping` or `anyExtendedKeyUsage`; a malformed or repeated extension disqualifies it), and sign with an allowlisted algorithm (§7.8); every signer constraint applies to the signer only; pins never repeat, and a token whose valid pinned issuers belong to two authorities counts for neither; format 2 (signing-certificate pins) is superseded but still decoded; the witness policy's digest binds the pin kind. A compromised issuing CA is exposed for the CA's lifetime (§21) | the CTO (2026-12-10): timestamp-authority pinning follows accepted best practice. The design is the orchestrator's reading of that practice (RFC 3161 §2.3, as Sigstore's timestamp verification does), from building it (`rpl-tsa` 0.1.2, `rpl-tlog` 0.6.0, `rpl-ops` 0.2.0, with `rpl-publisher` 0.2.2, `rpl-log-worker` 0.4.1 and `rpl-publisher-worker` 0.1.1 built on them) after Neon's review, which recommended the issuer's extended-key-usage rule; the reading, that rule and the §21 CA-compromise residual were confirmed by the CTO (2026-12-10, v0.3.9) |
| D67 | All four interaction models are in scope. The RPL records (1) results of experiments run on the platform, on any compute provider (the consensus engine integration feeds many of these); (2) non-experiment contributions, for example datasets the platform publishes; (3) experiments contributors ran on their own hardware, which they document in the log; and (4) curated public science: work by aligned open-science labs, added to colour in the ontology of the open DI research field (D38), as goodwill toward those labs. A curator may also record closed labs' published work, as long as doing so creates no licensing or legal exposure for the platform, because records in the log can't be expunged. This replaces the §2 non-goal "Anything about research done off-platform or by closed labs"; the log still can't vouch for how off-platform work was run, and for curated work it proves what the curator recorded and when, not how the originating lab ran the work nor that the lab endorsed the record (§2, §5, §21). The contracts of the models, the curator role and its rules for describing third parties' work are future work (§9) | the CTO (2026-12-10), including closed labs' published work and its condition. *The orchestrator's reading* of that condition, for every record: nothing goes into the log that could ever have to be removed (only digests, stable identifiers and links, the platform's own factual statements and pseudonymous keys; never third-party content or personal data, which live off the log where they can be corrected or erased), a constraint on the §9 schema, with a legal review (data protection and licensing) of the schema before the records layer ships (§9) |
| D68 | Trust tiers: every result carries a trust tier, at least **self-reported** (declared by its author; the log proves who claimed what and when, not that it ran as described), **platform-recorded** (run through the platform's recording, §11) and **replicated** (confirmed under §12). Higher tiers carry more weight in the platform's consensus and reputation systems, and replication can upgrade a self-reported result. The tier is part of the record envelope from the start (§9). The self-reported tier's limit is a §21 residual. The detailed tier contracts are future work (§9) | the CTO (2026-12-10) |
| D69 | Deployment plan: the first deployment is the log substrate only (genesis, sequencer, sealing, mirror, audit); the records layer (the §9 schema, the consensus engine integration, the interaction models' contracts) is deployed in later versions, and until then no record entries are appended. Later versions add entry kinds and redeploy Workers; nothing in the genesis changes. Post-genesis `ParamChange` (§7.5; needed for CA-pin rotation before the first pinned issuing CA expires in 2032-06, for adding witnesses and for registry changes) and a compromised log key (a new log, §21) need more than a redeploy (§7.9) | the CTO (2026-12-10). How no record entries are appended (the production `SUBMIT_TOKEN` stays unset, so `POST /add-entry` fails closed) is *the orchestrator's reading*, and so is the priority of `ParamChange`: an authority may move to a new issuing CA well before its pinned CA expires, so `ParamChange` is a near-term build after the records layer, not a 2032 deadline (§7.9, §21) |
| D70 | The production genesis is approved: origin `rpl.stationhouse.ai/log`, format 3, the two code-1 log keys of D65 (active, then standby), no witnesses, `P_k_tsa = 3` of the six D61 authorities with their issuing-CA pins, the timestamp-authority phase, 5,545 bytes built with `rpl-ops` from tag `ops-v0.2.0`, and genesis pin `f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893`, recorded as public deployment facts in §7.8.1. The genesis bytes were committed with the production deployment configuration (`rpl-log-worker` 0.4.3), and the log went live on 2026-12-11 (D71) | the CTO (2026-12-10), following D65 (which left the genesis to be built from the merged release) |
| D71 | The first deployment (§7.9.1), live since 2026-12-11: the sequencer, the seal publisher and the alert Tail Worker in one Cloudflare account, the one holding the `stationhouse.ai` zone, deployed from tag `deploy-production-v1`; the region `wnam` for the Durable Objects and the R2 buckets; a WAF Skip rule exempting only the log's hostnames from the zone's Security Level and Browser Integrity Check; the mirror's push token a fine-grained token of the CTO's own account, limited to the mirror's contents, until a GitHub App per environment replaces it; the log started by an operator-only `POST /init` that appends nothing but the genesis (§7.9); per-invocation CPU limits of 30 s (sequencer) and 60 s (publisher) | the CTO: the region (2026-12-10), the Skip rule and the push token (2026-12-11, the zone's plan refusing a configuration rule and no machine account existing). `POST /init` and the CPU limits are *the orchestrator's reading* |
| D72 | External-genesis mode (`rpl-log-worker` 0.5.0): the sequencer can run another tenant's log, whose leaf 0 is opaque bytes pinned by its `tlog-tiles` leaf hash, under that tenant's own context prefix and key-ID domain (neither RPL's, and no prefix relation with RPL's prefix in either direction) and its own code-1 keys, with an unattested policy (no witnesses or authorities, so no seals); with no such configuration, RPL's mode is unchanged byte for byte. `rpl-ops resign-checkpoint` stays RPL-only | built at the CTO's request (2026-12-11), so that the consensus engine's log runs on this code; the mode's rules are *the orchestrator's reading* |
| D73 | Monitoring and paging (§7.9.2): a Tail Worker inside Cloudflare, a freshness check on GitHub reading only the public endpoints, and an outside heartbeat on Healthchecks.io, which the seal publisher pings after every completed run and to which it reports a safety stop at once; one Slack webhook for every environment | the CTO: the Tail Worker and the freshness check (2026-12-10), one webhook (2026-12-11), Healthchecks.io, and keeping the freshness check alongside it while it costs nothing (2026-12-14). The thresholds (Appendix A) are *the orchestrator's reading* |

The v0.2 fixes to Neon's other findings are corrections consistent with these rulings (the CTO approved them as a set, 2026-12-05). Appendix B maps them. The v0.3 fixes to the confirmation round (Appendix C) are likewise corrections within these rulings. NB5's post-budget fallback was confirmed by the CTO as D45.

---

## Appendix A: Parameters

| Name | Meaning | Value |
|---|---|---|
| `P_seal` | Seal period: how often a batch checkpoint is attested and mirrored as a seal (D53; operator-only, §7.5) | **10 min** (D61), within `[P_seal_min, P_seal_max]` |
| `P_batch` | Sequencing batch period: how often the sequencer signs a checkpoint and a receipt batch (D53; operator-only, §7.5) | **5 s** (D61), `0 < P_batch ≤ P_seal_min` (**hard bound**) |
| `P_seal_min` / `P_seal_max` | **Hard bounds** on `P_seal` (`P_seal_min` also upper-bounds `P_batch`; `P_seal_max < P_mmd` with attestation/mirroring margin, confirmed by the CTO, 2026-12-10, D58; in the timestamp-authority phase that margin is token fetch + `P_batch` + mirroring, D57) | `P_seal_max` = **15 min** (D61); `P_seal_min` TBD, within `[P_batch, P_seal]` (5 s to 10 min with D61's values) |
| `P_mmd` | Maximum merge delay, from a receipt's `sequenced_at` to a mirrored seal that includes the record (O9a); `> P_seal_max` (confirmed by the CTO, 2026-12-10, D58) | **60 min** (D61) |
| `max_entry_size` | Deployment setting (not a `ParamChange` parameter, §7.5): the largest log entry the sequencer accepts, 1 to 65 535 bytes (`tlog-tiles`); in the timestamp-authority phase it must leave room for a seal record with at least `P_k_tsa` tokens (operator-checked; §7.2, D59) | ≤ 65 535 (default 65 535) |
| Publisher trigger interval (`STEP_INTERVAL_MS`) | Deployment setting (not a `ParamChange` parameter, §7.5): how often the seal publisher Worker's Cron Trigger runs (`*/10 * * * *`), and so how often the rolling audit steps; it is `P_seal`, and the cycle budget's estimate reads it. Hard-coded in the Worker's build and its trigger, so a change of `P_seal` must change both (D64; value confirmed by the CTO, 2026-12-10) | `P_seal` (**10 min**, D61) |
| `MAX_CATCHUP_COMMITS` | Deployment setting (compile-time constant of `crates/rpl-publisher-worker`): the most mirror commits a run walks back from the branch tip to its verified commit (one request each). A healthy run walks 0 or 1; 32 covers about five hours of runs whose saves failed, each of which counts as a failure and pages after `alert_after_failures`; a longer chain is a safety stop, cleared by bootstrap (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **32** commits |
| `audit.max_entries` | Deployment setting (the Worker's config): the most entries one rolling-audit step reads; a positive multiple of 256 (one entry bundle) so no bundle is read twice. At one step per `P_seal`, 16 bundles per step audit up to about 590 000 entries a day (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **4096** entries per step |
| `audit.max_seal_records` | Deployment setting: the most seal records one audit step verifies, at least 1, a hard bound per step; each record costs a composite signature and up to as many token verifications as `P_tsa_list` has authorities (six under D61; each verifying the token and its issuing-CA signature, D66), so this bounds a step's CPU. On a log where half the entries are seal records it binds, auditing about 9 000 records (18 000 entries) a day (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **64** records per step |
| `audit.max_tile_fetches` | Deployment setting: the tile fetches after which an audit step stops, at least 1, checked at each bundle boundary; bounds a step's requests within the Worker's per-invocation limit (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **128** fetches per step (approximate, checked per bundle) |
| `audit.stall_alert_hours` | Deployment setting: page when no audit step has made progress for this long, at least 1. Every successful run makes a step whatever the log's size, so 6 hours (36 missed steps at `P_seal` = 10 min) means the audit itself is failing while sealing goes on (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **6 h** |
| `audit.alert_after_hours` | Deployment setting: the floor of an audit cycle's budget, at least 1, for small logs; page when a cycle has run longer than `max(audit.alert_after_hours, CYCLE_BUDGET_FACTOR × expected)` without completing (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **24 h** |
| `CYCLE_BUDGET_FACTOR` | Deployment setting (compile-time constant): the slack on a cycle's expected duration (the steps its target needs at least, by entries or by counted seals, whichever is more, times the trigger interval, rounded up to an hour) before its budget pages; it covers steps cut short by the tile-fetch bound, a seal record cutting a bundle, and failed runs. Scaling with the log keeps a large log from paging for its size alone (a fixed 168 h would page forever past about 64 000 seals) (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **2** (dimensionless) |
| `alert_after_failures` | Deployment setting: consecutive failed publisher runs (not counting safety stops, which latch and page at once) before every further failure pages; with `P_seal` = 10 min and `P_mmd` = 60 min, 3 leaves about half of `P_mmd` to act (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **3** runs |
| `MIN_STATE_KEY_LEN` | Deployment setting (compile-time constant of `crates/rpl-publisher`): the shortest `STATE_HMAC_KEY` accepted, after dropping one trailing line ending; 32 bytes is the HMAC-SHA256 output length, the minimum RFC 2104 recommends (for example `openssl rand -hex 32`, 64 bytes of key material) (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **32** bytes |
| `MAX_STATE_KEY_FILE` | Implementation limit (compile-time constant of `crates/rpl-publisher`'s CLI): the most bytes `bootstrap-worker-state` reads from `--state-key-file`. A key is 32 bytes to a few hundred (64 hex digits from `openssl rand -hex 32`), so a longer file is the wrong file and is refused as a configuration error (exit 1), and the buffer holding the key is allocated once and wiped (§7.3; D64; value confirmed by the CTO, 2026-12-10) | **4096** bytes |
| `MAX_STATE_FILE_LEN` | Implementation limit (compile-time constant of `crates/rpl-publisher`): the largest `--state` file `seal-once` reads, about 40 years of seals every 10 minutes at 32 bytes each. A larger file is a load error: the run stops (transient, exit 2) for an operator to look, never a scan from index 0 (§7.2; D62; value confirmed by the CTO, 2026-12-10) | **64 MiB** |
| `MAX_VERIFIER_LEN` | Implementation limit (part of the `rpl-seal-scan-state/v1` encoding, `crates/rpl-tlog`): the longest verifier line a saved scan state carries (1 to 128 printable ASCII characters, neither starting nor ending with a space; the line is `rpl-tlog/<version> rpl-tsa/<version>`); a longer line doesn't decode (§7.2; D62; value confirmed by the CTO, 2026-12-10) | **128** characters |
| `MAX_BINDING_FIELD_LEN` | Implementation limit (part of the `rpl-seal-scan-state/v1` encoding, `crates/rpl-tlog`): the longest context prefix, key-ID domain or origin a saved scan state carries, matching the 255-byte limit on a signature's context string (FIPS 204 and FIPS 205); the scanner refuses to export a state with a longer field, so every state it exports decodes (§7.2; D62; value confirmed by the CTO, 2026-12-10) | **255** bytes |
| `limits.cpu_ms` | Deployment setting (each Worker's `wrangler.jsonc`): the CPU limit of one invocation. The heaviest measured (staging, 2026-12-11): a sequencer round that signs a checkpoint 2.2 to 2.6 s, a seal 1.4 s, a publisher run 0.27 to 0.58 s (§7.9.1; D71; *the orchestrator's reading*) | **30 s** (sequencer), **60 s** (publisher) |
| Freshness schedule | Deployment setting (`.github/workflows/rpl-freshness.yml`): how often GitHub is asked to run the freshness check, off the hour because GitHub delays the busiest minutes most; GitHub may still delay or skip runs (§21) (§7.9.2; D73; *the orchestrator's reading*) | every **15 min** (minutes 7, 22, 37, 52) |
| `EARLY_PAGE_MINUTES` | Deployment setting (`tools/rpl-freshness`): how long a receipted entry may stay unsealed before the freshness check pages, half of `P_mmd`, so the operator has the other half to act before O9a (§7.9.2; D73; *the orchestrator's reading*) | **30 min** |
| `CONSECUTIVE_FAILURES` | Deployment setting (`tools/rpl-freshness`): consecutive runs on which the log or the mirror can't be read before the freshness check pages (§7.9.2; D73; *the orchestrator's reading*) | **2** runs |
| Freshness weekly post | Deployment setting (`tools/rpl-freshness`): the post showing that the schedule still runs, made by the first scheduled run from its hour (§7.9.2; D73; *the orchestrator's reading*) | **Mondays, 09:00 UTC** |
| `ALERT_REPEAT_HOURS` / `REPEAT_HOURS` | Deployment setting (`crates/rpl-alert-worker`, `tools/rpl-freshness`): while an alert keeps occurring, the hours between two notices of it after the first (§7.9.2; D73; *the orchestrator's reading*) | **6 h** |
| `ALERT_QUIET_HOURS` | Deployment setting (`crates/rpl-alert-worker`): the hours without an occurrence after which an alert's record expires silently (the sequencer has no clean-run signal to clear one with) (§7.9.2; D73; *the orchestrator's reading*) | **24 h** |
| `MAX_POSTS_PER_HOUR` | Deployment setting (`crates/rpl-alert-worker`): the most Slack messages an hour carrying one Worker's notices; the publisher's safety stops and latch notices are never capped (§7.9.2; D73; *the orchestrator's reading*) | **20** messages |
| Heartbeat period / grace | Deployment setting (the Healthchecks.io check, created by `docs/DEPLOY.md` P10): the service pages when no ping has arrived for the period plus the grace; the period is `P_seal`, and the grace allows for missed triggers and slow runs (§7.9.2; D73; *the orchestrator's reading*) | **10 min** / **40 min** |
| Heartbeat `TIMEOUT_MS` | Implementation limit (compile-time constant of `crates/rpl-publisher-worker`): how long a ping may take; a failed or slow ping is logged and never fails the run (§7.9.2; D73; *the orchestrator's reading*) | **10 s** |
| `P_clock_skew` | Allowed clock skew of witnesses, timestamp authorities (including their stated accuracy), and receipt term / O9a checks | **2 s** (D61), ≥ the largest accuracy stated by an authority in `P_tsa_list` (D58; the largest stated is 1 s, and IdenTrust states none) |
| `P_tsa_list` | Public RFC 3161 timestamp authorities used before partner witnesses (D48) | **DigiCert, Sectigo, GlobalSign, Microsoft, Certum, IdenTrust** (D61; each signing with RSA-3072 or larger, or P-384, D51; at most one per organisation, D55; one to four issuing-CA pins each, genesis format 3, D56 and D66, the orchestrator's reading of the CTO's best-practice ruling, confirmed by the CTO, 2026-12-10); pinned at genesis; changes by `ParamChange` (§7.2, §7.5) |
| `P_k_tsa` | Timestamp tokens a seal needs in the timestamp-authority phase | **3** (D61; tolerates one faulty authority for `T_ckpt`, two for `T_late`, and three of six unavailable), ≥ 3 (**hard bound**; pinned at genesis; so `2·f_tsa < P_k_tsa` tolerates at least one faulty authority for `T_ckpt`) |
| `P_beacon_lag` | Furthest future beacon round a record may name (`> P_seal_max + 2·P_clock_skew + 1 s`, confirmed by the CTO, 2026-12-10, D58; note: `> P_mmd + 2·P_clock_skew + 1 s` also tolerates sealing delayed up to `merge_deadline`) | TBD (with D61's values, `> 15 min 5 s`; `> 60 min 5 s` for the note) |
| `P_param_delay` | Seals before a parameter change takes effect | TBD, ≥ `P_param_delay_min` |
| `P_param_delay_min` | **Hard bound** on `P_param_delay` | TBD |
| `P_censor_tol` | Censorship incidents before a §7.7 trigger | TBD |
| `P_k_wit` / `P_n_wit` | Witness threshold | TBD (the engine uses 4-of-5); bootstrap: 0 in TSA phase (D48), then 1 external (self-run only as residual fallback) |
| `P_rep[class]` | Replication sampling rate; `P_rep[proof] = 1` | TBD |
| `P_rep_timeout` | Replayer deadline before replacement | TBD |
| `P_dispute_n` | Independent-partner adjudicators in a non-self-certifying dispute | TBD |
| `P_lineage_excl_depth` | Lineage depth excluded from replayer draws | TBD |
| `P_tol[class]` | Replication tolerance (exact for G4a) | TBD, measured |
| `P_run_timeout[class]` | Dispatch overdue threshold; dispatched-plan reveal backstop | TBD |
| `P_family_window` | Window for showing an author's related unrevealed and unrun plans | TBD |
| `P_cert` | Seals per compute certificate (operator-only, §7.5) | TBD, ≤ `P_cert_max` |
| `P_cert_max` | **Hard bound** on `P_cert` | TBD |
| `P_unaccounted_max` | Unaccounted-compute share that triggers a flag | TBD |
| `P_k_cust` / `P_n_cust` | Custody threshold | 3-of-5 target (D28); bootstrap smaller |
| `P_k_retract` | Governance quorum for third-party retraction | TBD |
| `P_grade_vendors` | Optional independent grade environments on different vendors | TBD (default 1) |
| `P_qhold` / `P_qhold_period` | Per-key, per-item-set held-out pacing per period (fairness; paces, never refuses) | TBD |
| `P_qhold_global` | Lifetime cap on graded runs per held-out item set (security, D44); reaching it retires and rotates the set | TBD |
| `P_reveal` | Held-out reveal schedule | TBD |
| `P_exposure_max` | Exposures before retirement | TBD |
| `P_release_sla` | Response time for a custodian service's automated release (`> P_batch + P_mmd`, conservatively `> P_seal_max + P_mmd`, plus custodian processing time) | TBD (with D61's values, `> 60 min 5 s`, conservatively `> 75 min`, plus custodian processing time) |
| `P_disclosure` | Security disclosure deadline | **30 days** (D35); also its own hard bound |
| `P_hazard_default` | Zero-discretion default when the panel is conflicted (D42) | TBD |
| `P_hazard_cap` | Staged hazard disclosure cap | TBD, ≤ `P_hazard_cap_max` |
| `P_hazard_cap_max` | **Hard bound** on `P_hazard_cap` | TBD |
| `P_bug_frac` | Planted-bug share per split | 0.2–0.3 (D23) |
| `P_budget` | FVBench budget tiers (operator-only, §7.5) | TBD |
| `P_check_cpu` / `P_check_mem` | Checker resource caps | TBD |
| `P_sybil` | Stated Sybil cost (contributors only) | from ADR-001 |

## Appendix B: v0.1 review findings → v0.2 fixes

| Finding | Fix |
|---|---|
| B1 operator veto over reveal; unverified sealing | D40: published ciphertext, VSS, `SealCheck`; O13, O15 |
| B2 API dashboard read; answer key in harness VM | D41: two keys, solve/grade split, grade environment with no egress; §5.1 and §16.5 scoped honestly; XP |
| B3 witness bound | §4 rows split; §7.4 correct bound; A-witness |
| B4 image governance, binding, release censorship | §16.3 approval and revocation; §16.4 handshake, log before release, inclusion check; O10; XQ |
| B5 timestamps | §7.2 witness-quorum `T_ckpt`; §7.6 round constraints; A-clock; O3 |
| B6 E6 vs D37 | D42; O18 |
| B7 `ParamChange` governance | §7.5 cosignatures, hard bounds, non-retroactive; O16 |
| B8 operator Sybils | D44: global budget; A-id restated; O22 |
| M1 day-one metadata leak; run race; delivery | D43: one-time keys, sealed lineage, committed recipients, sensitive-run mode; out-of-band delivery |
| M2 declaration splitting; unrevealed plans; grinding | §10 live N and author-level visibility; O21; beacon after irrevocable dispatch request; `dispatch_index` |
| M3 covert channels; open-weights RCE | §16.4 aggregates, quantization, no telemetry, safetensors |
| M4 kill-after-call; concurrency | Exposure at release; O11, O12 restated |
| M5 `P_k_grade` vs D25 | Removed; post-reveal re-check; optional `P_grade_vendors` |
| M6 G4a exactness; SMT; disputes | §5 restated; §12.3–12.4 |
| M7 O8 vacuous; shadow accounts | §13; O8 restated; A-billing |
| M8 mirror admin | §7.3 witness-operated mirrors; A-mirror |
| M9 extension edges; missing kinds; direction; O6; `mutated_from` | §8; O6; §18.2 |
| M10 FVBench vacuity and grading | §18.3–18.4; F10–F14 |
| M11 O9 overload; O5, O14; missing obligations | O9a, O9b; O5, O14 restated; O16–O22; §20.1 |
| M12 XF residual | §4.1 |
| M13 `RecordedResponse` authenticity; telemetry | §11 |
| M14 retraction authority | §14; O20 |
| m1–m7, N1–N6 | Parameters reconciled (Appendix A); assumptions added (§6); labels resolved (all confirmed); §9 mapping; G2 scoped; §16.9 heuristic; §7.1 off-log content; tombstones; universal assumptions footnote (§5); E1–E7 scope; joint CPU+GPU attestation; copyleft note |

## Appendix C: v0.2 confirmation findings → v0.3 fixes

| Finding | Fix |
|---|---|
| NB1 median time vs. collusion bound | `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)` in §4, §6, §7.4; O23 |
| NB2 plaintext solve→grade handoff; reference spec missing from grading bundle | §16.4 step 5: encrypted, attested, signed handoff; O24; §16.2 grading bundle carries pinned reference |
| NB3 `SealCheck` trusted operator storage; O10 vs `SealCheck`; role binding | §15 `SealCheck` fetches from an independent mirror over pinned TLS; custodians check availability; semantic-validity claim scoped; O10 partitioned by role |
| NB4 hash-only witnesses vs. drand check | §7.6: verifiers, replayers and custodians reject bad rounds; witnesses stay hash-only |
| NB5 O22 unsatisfiable | O22a (unconditional security bound) + O22b (conditional rotation; post-budget label if pool empty; never refused); floor replaced by per-key pacing. D45 (the CTO) |
| NM1 Sybil dispute majority; O7 scope | §12.3: self-certifying work decided by proof or trace; otherwise adjudicators from the independent partner pool; O7 per key |
| NM2 censorable or abusable revocation | §16.3 gossip plus witness-mirror revocation; single-custodian quarantine with `P_k_cust` override; O25 |
| NM3 O12 concurrency; release-count rule | §16.6 first release counts as exposure; clean = no other release ≤ R's outcome; O19 counts `P_k_cust`-release runs |
| NM4 `planned_n`, seeds, O21 anchor, plan commit | §10 `N = max(Σ planned_n, dispatches)`; seed binds `dispatch_request_id`; deadlines anchored to the request; `SealCheck` verifies `plan_commit`; O1, O9b, O21 |
| NM5 critical-parameter list incomplete | §7.5 inverted: everything is cosigned except `P_seal`, `P_cert`, `P_budget`; more hard bounds; O16 uses `P_param_delay` |
| NM6 sensitive-run mode unspecified | §11 `role: sensitive`: enclave self-seals and publishes to a mirror directly; O10, O15 |
| Nm1 founders as governance quorum | §14: governance needs ≥ `P_k_cust` custodian signatures |
| Nm2 default recipients; O18 under one-time keys | E6 `RecipientRegistry`; O18 detection at reveal |
| Nm3 hygiene (8 items) | `P_release_sla` cited; inline review ID removed; `CustodianReveal` and `DisclosureDecision` referenced; D6 cited; safety-property scoping in §18.3; bootstrap wording; plan ciphertext always published; trajectory contamination path; pinned witness keys |

## Appendix D: v0.3 confirmation findings → v0.3.1 fixes

| Finding | Fix |
|---|---|
| NNB1 one-sided handoff | §16.4 step 5: the solve VM verifies the grade VM's approved `grade` attestation before encrypting; O24 mutual |
| NNB2 O22a counted published results per period | §16.7 and O22a: a lifetime cap on `P_k_cust`-release grading runs per item set, published or not; at the cap, releases stop and the set reveals; labels renamed *in-budget* / *post-budget* |
| NNM1 unbounded operator-only parameters | Hard bounds on `P_seal` and `P_cert` (§7.5, Appendix A) |
| NNm1 O18 under one-time keys; O12 time ordering | O18 detection at reveal; O12 uses checkpoint sequence numbers |

Neon's verdict on v0.3: once these four land, freeze and start the Quint models; no further design review round is needed. **The CTO signed off on the NB5 fallback (D45) and froze v0.3.1 on 2026-12-05.**

## Appendix E: v0.3.2 changes (from the first formal models)

| Change | Where | Decision |
|---|---|---|
| A-log proved at the model level: the log model and its unbounded Lean proofs are in this repository | Header, §6, §7.1, O26 | D46 |
| Merkle bridge to RFC 6962 (RFC 9162 §2.1) proofs added as an obligation | O27 | D46 |
| O3's lower bound reads `T_late` (`round_time(r) ≥ T_late + 1 s + P_clock_skew`); `T_late` defined; whole-second rounding stated | Conventions, §7.2, §7.6, O3, O23 | D47 |
| Timestamp-authority phase before partner witnesses; `A-tsa`; `P_tsa_list`, `P_k_tsa` | §4, §6, §7.2, §7.4, §21, Appendix A | D48 |
| Operator-hosted checkpoint mirror before independent mirrors, as a residual | §6, §7.3, §21 | D49 |
| `A-tsa` strengthened to `2·f_tsa < P_k_tsa` for `T_ckpt` (`f_tsa < P_k_tsa` for `T_late`) with liveness (`≥ P_k_tsa` live); `P_k_tsa ≥ 3` made a hard bound | §4, §6, §7.2, §7.5, Appendix A | D48 (review fix) |
| Operator multi-fork pre-timestamping residual on O3 stated for the TSA phase (accepted as a residual by the CTO (2026-12-09, D50)) | §5, §5.1, §6, §7.2, §7.6, O3, §21, §22 | D48 (review fix), D50 |
| Log prerequisite stated for held-out custody and attested evaluation (witness phase 2 or 3 and an independent mirror) | §7.2, §16.1, §21 | D48, D49 (review fix) |
| O27 restated over an abstract domain-separated injective hash, entry lists and arbitrary well-formed tree heads, with Rust conformance via tests; `A-log` scoped as proved at the model level until O27 completes | Header, §6, O27 | D46 (review fix) |
| Operator-hosted checkpoint mirror residual scoped (relying-party gate and split-view loss; never applies to `A-storage`) | §6, §7.3, §21, D49 | D49 (review fix) |
| `P_tsa_list` and `P_k_tsa` pinned at genesis; pre-custodian operator-signed `ParamChange` with `P_param_delay` notice as bootstrap residual; custodian governance once custodians exist; downgrade-proof cutover `ParamChange` to witness phase 2 or 3 | §7.2, §7.4, §7.5, O16, §21, Appendix A | D48 (review fix) |
| Granularity prose fixed; TSA preimage (SHA-256 of canonical checkpoint text), distinct-authority counting, floored `genTime`, `round_time(r) ≥ T_late + 1 s + P_clock_skew` boundary (*the orchestrator's reading*), and lower-middle median `t_{⌊(m−1)/2⌋}` (*the orchestrator's reading*) specified | Conventions, §7.2, §7.6, O3, O23, §20.1 | D47, D48 (review fix) |
| Self-run witness fallback and its residual risk added | §7.4, §21, Appendix A | D48 (review fix) |
| Threat model, guarantees, operator honesty statement, and `A-mirror` / `A-witness` / `A-clock` updated for D46–D49 | §4, §5, §5.1, §6 | D46–D49 (review fix) |
| O26 tightened to match `Log.lean` clauses and explicit G1 exclusions | O26 | D46 (review fix) |
| O23 extended to TSA attestations and `≥ k` distinctness; §20.1 O3 vacuity witnesses updated for `T_late`, gap, and `≥` boundary | O23, §20.1 | D47, D48 (review fix) |
| Merkle RFC citation unified as `RFC 6962 (RFC 9162 §2.1)` | Header, §6, O27, Appendix E | D46 (review fix) |
| `T_late` true-time bound (`+ P_clock_skew`) and record-level `T_late` definition stated | §7.2 | D47 (review fix) |
| Undefined label removed from D47 | §22 (D47) | D47 (review fix) |
| §20 obligation table reordered numerically (`O26`, `O27` after `O25`) | §20 | D46 (review fix) |
| `crates/rpl-tlog` implementation-coverage note added | §7.1 | D46 (review fix) |
| O27 proved in Lean (`lean/ProvenanceLedger/Merkle.lean`, PR #3) with Lean-generated Rust conformance vectors (`merkle_vectors.rs`) and the tightened hash assumption (injective leaf and node hashing; domain separation only for `mth_inj`); `A-log` proved end to end, availability stated out of scope | Header, §6, §7.1, O27 | D46 |
| Post-quantum signatures (composite ML-DSA-87 + SLH-DSA log key, per-batch receipts, ML-DSA-44 `subtree/v1` or composite witnesses; Ed25519 counts for nothing; classical RSA-3072+ / P-384 TSAs with logged tokens) | Header, §6, §7.1, §7.2, §7.4, §16, §21, Q7, §22, Appendix A | D51 |
| drand's BLS12-381 exposure stated as a residual | Header, §6, §7.6, §21, §22 | D52 |
| D49 confirmed by the CTO | §7.3, §22 | D49 |

## Appendix F: v0.3.3 changes (from building the sequencer)

| Change | Where | Decision |
|---|---|---|
| Two tiers: batches every `P_batch` (log-signed checkpoint and receipt batch) and seals every `P_seal` (attested and mirrored); only seals count for `T_ckpt`, `T_late`, `P_mmd`, O10, O12 and verification; unsealed-window and XF boundaries stated (same-seal `leaf_index` tie-break is *the orchestrator's reading*) | Header, Conventions, §4.1, §5, §5.1, §6, §7.1–§7.4, §7.6, §12.1, §16.4, §16.6, O10, O12, O23, §20.1, §21, §22, Appendix A | D53 |
| `P_batch` added to the operator-only allowlist, with hard bound `0 < P_batch ≤ P_seal_min`; `P_seal_max < P_mmd` and `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` (*the orchestrator's reading*), and `P_release_sla` aligned | §7.5, §7.6, Appendix A | D53 (review fix) |
| O9a judged on the seal's median `T_ckpt` (the earliest attestation, proposed first, rejected: one backdating attester could suppress accusations), with issuance-time receipt term checks, immediate replacement attribution (O27), and stalled-seal local alarm | Header, Conventions, §6, §7.1, §7.2, O9a, §22, Appendix A | D54 (review fix) |
| The genesis entry specified (contents, pin, validation, normative byte layout in `crates/rpl-tlog` and pointers to `composite.rs`, `receipt.rs`, `rpl-sig`) | Header, §7.8 | D48, D51 |
| `crates/rpl-tlog` implementation-coverage note updated for v0.3.0 | §7.1 | D46, D48, D51 |

## Appendix G: v0.3.4 changes (from building the timestamp-authority verifier)

| Change | Where | Decision |
|---|---|---|
| `P_tsa_list` holds at most one authority per organisation (audited at genesis and `ParamChange`) | Header, §6 (`A-tsa`), §7.2, §7.5, §7.8, §21, §22, Appendix A | D55 |
| Authorities pinned by one to four certificate hashes, counted once by name; genesis format 2 (format 1 retired before deployment); `m ≤ 64`; the compromised or retired pin residual; historical seals verify under the list active at their size (amended in v0.3.8 to issuing-CA pins, genesis format 3, D66, the orchestrator's reading of the CTO's best-practice ruling, confirmed by the CTO, 2026-12-10) | Header, §7.1, §7.2, §7.5, §7.8, §21, §22, Appendix A | D56 |
| Seal records: a seal's tokens live in one sequencer-signed log entry (signature kind 3); the first valid record per size counts, sizes strictly increase; final once mirrored; mirror edits can't change seal times | Header, §6 (`A-clock`, `A-sig`), §7.1–§7.3, §7.5, §7.8, O23, §22, Appendix A | D57 |
| `P_clock_skew` covers the authorities' stated accuracy (audited; `rpl-tsa` records it without rejecting) | Header, §6 (`A-tsa`), §7.2, §7.5, §7.8, §21, §22, Appendix A | D58 |
| The orchestrator's readings on `P_seal_max < P_mmd`, the `P_beacon_lag` bound, the same-seal `leaf_index` tie-break and `crates/rpl-tsa`'s two strict-DER tolerances confirmed | §4.1, §7.5, §7.6, §21, §22, Appendix A | D58 |
| A window rule between consecutive seals (first draft of D57) was rejected in review: its boundary was circular, the operator-hosted mirror could move it, and it doubled finality latency | §7.2 | D57 (review fix) |
| Confirmation wording: a seal record's validity spelled out for invalid and duplicate-authority tokens (`0 < size(S) ≤ i`, at most `\|P_tsa_list\|` tokens, log-order scan, self-verifying alarm); the timestamp-authority phase's `P_mmd` margin; seal records listed under `A-sig`; §7.3's coverage of a seal | §6 (`A-sig`), §7.2, §7.3, §7.5, Appendix A | D57 (confirmation fix) |

## Appendix H: v0.3.5 changes (from building seal records and proving O23)

| Change | Where | Decision |
|---|---|---|
| Only the seal request appends a seal record; every other append path refuses entries beginning with `rpl-seal-record/` (closing replay and framing or token-tampering attacks; leaf 0 is the pinned genesis) | Header, §7.2, §22 | D59 |
| The sequencer's durable seal floor, written before sequencing; one seal request at a time (refused while one is in flight or while a record waits unsequenced); a lost append only delays | Header, §7.2, §22 | D59 |
| The seal-record entry budget (`max_entry_size` ≤ 65 535 bytes; about 48.7 KB for tokens and their lines with the code-1 key; all six compliant authorities fit in a 54.4 KB record) | §7.2, §7.5, Appendix A | D59 |
| Alarms on every structural defect under a valid kind-3 signature; no alarm for a token shortfall alone | Header, §7.2, §22 | D59 |
| Only the counted record gives a seal's times; relying parties scan every entry contiguously from index 0 (the genesis), each authenticated against a mirrored checkpoint | Header, §7.2, §7.3, §21, §22 | D59 |
| O23 proved in Lean (attester distinctness as a hypothesis; `tCkpt_eq_lowerMedian` matches `crates/rpl-tlog`'s sort-and-index computation; vacuity witnesses) | Header, §7.1, §7.2, §20 (O23) | O23 |
| Review fixes: stale v0.3.4 counting text replaced; validity lists well-formedness, origin and token-hash checks; the framing argument covers replay alarms and every append path; `max_entry_size` is a deployment setting outside `ParamChange`; §7.1 status; §21 scan cost | §7.1–§7.3, §7.5, §21, §22, Appendix A | D59 (review fix) |

## Appendix I: v0.3.6 changes (from building the seal publisher)

| Change | Where | Decision |
|---|---|---|
| The seal-floor rule keeps no exception; a floor refusal is a `409` carrying `rpl-seal-floor`; a lost seal on an idle log is recovered by one operator-only seal nudge (`0 < size ≤ floor`, `floor ≥ 1`, sharing the seal gate and pool latch; an ordinary entry, refused on every other append path) | Header, §7.1, §7.2, §9, §22 | D60 |
| The publisher mirrors only a checkpoint that extends the mirror's head (and `S`, for a new seal) and passes a clean scan from the genesis counting the seal record; it catches the mirror up after an interruption and recovers a floor-refused seal in the same run (proving extension before nudging, at most once per run) | Header, §7.1, §22 | D60 |
| A mirror's separate head copy is kept byte-identical to its largest immutable checkpoint (repaired on the next run, even when idle); a foreign copy (including any copy on an empty mirror) is a safety alarm and is never overwritten | Header, §7.3, §22 | D60 |

## Appendix J: v0.3.7 changes (the CTO's confirmations and the first deployment)

| Change | Where | Decision |
|---|---|---|
| D59 and D60 confirmed by the CTO; their *orchestrator's reading* marks removed | Header, §7.2, §22 | D59, D60 |
| The first deployment's log-key custody (Worker secret, encrypted offline backup the CTO holds, standby key pinned at genesis), stated with its residual and the sequencer's current one-key limit (lifted in v0.3.8, D63) | Header, §7.1, §21, §22 | D61 |
| The first deployment's values: `P_tsa_list` (six authorities), `P_k_tsa = 3`, `P_clock_skew` = 2 s, `P_batch` = 5 s, `P_seal` = 10 min, `P_seal_max` = 15 min, `P_mmd` = 60 min | Header, §22, Appendix A | D61 |
| The checkpoint mirror is a public GitHub repository, and the seal publisher runs as a Cloudflare Cron Trigger Worker | Header, §7.1, §7.3, §22 | D61 |
| The mirror branch is protected against force-pushes and deletion, with a non-bypassing contents-only push token, to keep earlier Git commits against a Cloudflare-only compromise; branch-tip rewrites, commit-history auditing and GitHub admin compromise stated | §7.3, §21 | the orchestrator's reading, extending D61; confirmed by the CTO, 2026-12-10, as D61 (7) (v0.3.9) |

## Appendix K: v0.3.8 changes (built after v0.3.7, and the CTO's rulings of 2026-12-10)

The CTO's rulings recorded here are D65 (the origin and the key ceremony) and D66's ruling that timestamp-authority pinning follows accepted best practice. Every other change was *the orchestrator's reading*, awaiting the CTO's confirmation; the rows once marked **to confirm** were the ones the header listed, and the CTO confirmed all of them on 2026-12-10 (v0.3.9, Appendix L); they are now marked **confirmed by the CTO**. The other rows' readings still await confirmation.

| Change | Where | Decision |
|---|---|---|
| A seal scan can save its progress (`rpl-seal-scan-state/v1`, bound to the log's binding, the verifier's version line and the witness policy's digest) and a later scan resume from it after a consistency proof from the saved checkpoint, with exactly the verdicts of a scan from index 0; a fork against saved state is a safety stop; the publisher saves state only for checkpoints the mirror holds | Header, §7.1, §7.2, §7.3, §21, §22 (D59, D62) | D62, *the orchestrator's reading* |
| A tile that doesn't authenticate against the log's signed checkpoint is a read fault, retried, never evidence of a fork (`rpl-tlog` 0.4.3, `rpl-publisher` 0.1.1) | §7.1 | *the orchestrator's reading*, within D59 and D60 |
| The sequencer signs with whichever genesis log key its secret holds and checks everything it reads back against every genesis key; failover to the standby key needs only the secret changed and a restart; genesis log keys must be of code 1; v0.3.7's one-key limit lifted | Header, §7.1, §7.8, §22, Appendix J | D63, *the orchestrator's reading* |
| The failover stall (a crash in the first round after a failover), its runbook and `rpl-ops resign-checkpoint`, with the upstream Azul change as the long-term fix | §7.1, §21, §22 | D63, *the orchestrator's reading* |
| The seal publisher Worker: the mirror's history proven before every run (a bounded first-parent walk under a strict per-commit allowlist, every added entry opened under the genesis policy, the head copy byte-identical to the largest entry, any violation latching); one atomic commit per publish with the ref update as compare-and-swap; what a writer without the log key can still plant (a genuine log-signed checkpoint never sealed) | Header, §7.1, §7.3, §21, §22 | D64, *the orchestrator's reading* |
| **Confirmed by the CTO, 2026-12-10** (was *to confirm*): the Worker's state in R2 is authenticated with HMAC-SHA256 under `STATE_HMAC_KEY`, a bad tag latching (for this host, a change from D62's unauthenticated state, because R2 is writable by anyone with the Cloudflare account's storage access) | Header, §7.3, §21, §22 | D64, the orchestrator's reading; confirmed by the CTO, 2026-12-10 (v0.3.9) |
| The rolling audit (a scan from index 0 in bounded steps, compared with the saved state), its stall alert and size-scaled cycle budget, the safety latch and its runbook, and `bootstrap-worker-state` | Header, §7.3, §21, §22 | D64, *the orchestrator's reading* |
| **Confirmed by the CTO, 2026-12-10** (was *to confirm*): the Worker's limits as Appendix A deployment settings: the trigger interval (`P_seal`), `MAX_CATCHUP_COMMITS` 32, `audit.max_entries` 4096, `audit.max_seal_records` 64, `audit.max_tile_fetches` 128, `audit.stall_alert_hours` 6, `audit.alert_after_hours` 24, `CYCLE_BUDGET_FACTOR` 2, `alert_after_failures` 3, `MIN_STATE_KEY_LEN` 32 bytes; and the saved-state input and encoding caps `MAX_STATE_KEY_FILE` 4096 bytes, `MAX_STATE_FILE_LEN` 64 MiB, `MAX_VERIFIER_LEN` 128 and `MAX_BINDING_FIELD_LEN` 255 | Header, §7.3, §7.5, Appendix A | D62, D64, the orchestrator's reading; confirmed by the CTO, 2026-12-10 (v0.3.9) |
| The production log's origin is `rpl.stationhouse.ai/log` | Header, §7.8, §22 | D65, the CTO |
| The key ceremony is done: both code-1 log keys generated offline by the CTO with `rpl-ops` (tag `ops-v0.1.2`), age-encrypted backups kept by the CTO, only the public keys handed over; key IDs and the genesis pin stay out of this document (the genesis is built later from the merged release; v0.3.9 records them, §7.8.1, D70) | Header, §7.1, §22 | D65, the CTO |
| **Confirmed by the CTO, 2026-12-10** (was *to confirm*): timestamp authorities pinned by issuing CA in genesis format 3 (format 2 superseded, still decoded): the signer constraints on the unique `sid` certificate only, a pinned CA from the token's own bag directly issuing it (one level, offline), the CA's checks including the rule that an extended key usage on it, if present, includes `id-kp-timeStamping` or `anyExtendedKeyUsage` (a malformed or repeated extension disqualifying it), the allowlisted certificate signature algorithms, fail-closed counting across two authorities, and the pin kind bound into the policy digest | Header, §6 (`A-tsa`), §7.1, §7.2, §7.5, §7.8, §22, Appendix A, Appendix G | D66: the CTO's ruling to follow accepted best practice; the design, the orchestrator's reading, confirmed by the CTO, 2026-12-10 (v0.3.9) |
| The seal-record budget re-measured with real tokens carrying their issuing CAs: 37,041 bytes of tokens, a 54,359-byte record, under 65,535 | §7.2 | D66, D59 |
| **Confirmed by the CTO, 2026-12-10** (was *to confirm*): the §21 residual of a compromised issuing CA (tokens for that authority until the CA expires, 2032-06 to 2041-07 for the six D61 authorities, or a `ParamChange` removes the pin; still one faulty authority per organisation) | §21 | D66, the orchestrator's reading; accepted by the CTO, 2026-12-10 (v0.3.9) |
| **Confirmed by the CTO, 2026-12-10** (was *to confirm*, carried from v0.3.7): the mirror branch protected against force-pushes and deletion, with a non-bypassing contents-only push token | §7.3, §21 | the orchestrator's reading, extending D61; confirmed by the CTO, 2026-12-10, as D61 (7) (v0.3.9) |
| Review fixes (Neon's review of v0.3.8): replaying or deleting the Worker's authenticated state never causes a wrong verdict but can latch the Worker, stall sealing or keep the audit from completing; unreadable and undecodable state per object; the audit's comparison below the smaller head; `check-mirror` reports an unsealed checkpoint only if it covers no counted seal; `resign-checkpoint` is timestamp-authority phase only; the cross-authority condition as part of D66's rule, checked before `genTime`; *the orchestrator's reading* marked inline and in the CTO's rows it amends; crate versions as built | Header, §7.1, §7.2, §7.3, §7.5, §7.8, §21, §22, Appendix A, Appendix G | D62–D64, D66 (review fix), *the orchestrator's reading* |

## Appendix L: v0.3.9 changes (the CTO's confirmations, the interaction models and the production genesis)

Every change here records a ruling of the CTO's of 2026-12-10, except those marked *the orchestrator's reading*, which await the CTO's confirmation.

| Change | Where | Decision |
|---|---|---|
| The protected mirror branch with a non-bypassing contents-only push token confirmed, recorded as D61 (7); its reading marks removed | Header, §7.3, §21, §22 (D61), Appendix J, Appendix K | D61, the CTO |
| The HMAC on the publisher Worker's R2 state confirmed; its reading marks removed (the rest of D64 stays *the orchestrator's reading*) | Header, §7.3, §21, §22 (D64), Appendix K | D64, the CTO |
| The v0.3.8 Appendix A limits confirmed (the trigger interval, `MAX_CATCHUP_COMMITS`, the `audit.*` settings, `CYCLE_BUDGET_FACTOR`, `alert_after_failures`, `MIN_STATE_KEY_LEN`, `MAX_STATE_KEY_FILE`, `MAX_STATE_FILE_LEN`, `MAX_VERIFIER_LEN`, `MAX_BINDING_FIELD_LEN`); their reading marks removed (D62's design stays *the orchestrator's reading*) | Header, §7.3, Appendix A, §22 (D64), Appendix K | D62, D64, the CTO |
| The issuing-CA pinning reading of the CTO's best-practice ruling confirmed, including the issuer-EKU rule; its reading marks removed | Header, §7.2, §7.8, §22 (D56, D66), Appendix A, Appendix G, Appendix K | D66, the CTO |
| The §21 residual of a compromised issuing CA accepted | Header, §21, §22 (D66), Appendix K | D66, the CTO |
| All four interaction models in scope; the §2 non-goal on off-platform and closed-lab research replaced by one on vouching for off-platform work (for curated work, the log proves what the curator recorded and when, not how the originating lab ran it nor that the lab endorsed the record); Q8 tombstoned | Header, §1, §2, §5, §8, §9, §19, §21, §22 | D67, the CTO |
| A curator may record closed labs' published work, as long as doing so creates no licensing or legal exposure for the platform, because records in the log can't be expunged; §2's non-goal keeping closed labs' work out (in this version's first draft) replaced by one on legal exposure | Header, §1, §2, §8, §9, §22 (D67) | D67, the CTO (2026-12-10) |
| Nothing goes into the log that could ever have to be removed: a record holds only digests, stable identifiers and links, the platform's own factual statements and pseudonymous keys; third-party content and personal data (including authors' names, emails and affiliations) live in an off-log display layer that can be corrected or erased, and contributors' own files live off the log, so a takedown leaves only a digest; a constraint on the §9 schema | Header, §2, §9, §21 (Q12), §22 (D67) | D67, *the orchestrator's reading* |
| Trust tiers (self-reported, platform-recorded, replicated, in ascending order), part of the record envelope from the start; the self-reported and curated limits stated in §5 and as a §21 residual | Header, §1, §2, §5, §9, §11, §12, §19, §21, §22 | D68, the CTO |
| The records layer's open items listed as future work (schema, tier and model contracts, curator role, contributor identity for uploads, external write-up integration, permanence and personal-data rules for uploads); Q12 added | §9, §21 | D67, D68 |
| Open item: a legal review (data protection and licensing) of the §9 schema before the records layer ships | Header, §9, §21 (Q12), §22 (D67) | D67, *the orchestrator's reading* |
| Deployment plan: the log substrate first, the records layer later; what needs more than a redeploy (post-genesis `ParamChange`, a compromised log key) | Header, §7.9, §9, §22 | D69, the CTO |
| No record entries until the records layer: the production `SUBMIT_TOKEN` stays unset, so `POST /add-entry` fails closed | §7.9, §22 (D69) | D69, *the orchestrator's reading* |
| Post-genesis `ParamChange` is a near-term build (after the records layer, within months), not a 2032 deadline: an authority may move to a new issuing CA well before its pinned CA expires and then stops counting, and each authority out shrinks `P_k_tsa = 3` of six's margin for unavailable authorities; a §21 residual | Header, §7.9, §21, §22 (D69) | D69, *the orchestrator's reading* |
| The production genesis approved and recorded as public deployment facts (origin, format, log-key IDs, witness and timestamp-authority policy with issuing-CA pins, phase, size, build tag, genesis pin); its bytes follow with the production deployment configuration | Header, §7.8.1, §22, Appendix K | D70, the CTO |
| Review fixes (Neon's review of v0.3.9): curated public science's limits in §2, §5 and §21; the §7.3 confirmation scoped to the HMAC; the §21 off-platform selective-reporting defection is XB, not XB′; "every platform run" in §11; registry changes cited as "for example §8.3"; the tiers' ascending order | §2, §5, §7.3, §7.9, §9, §11, §21, §22 | D64, D67–D69 (review fix) |

## Appendix M: v0.3.10 changes (the first deployment, external-genesis mode and paging)

Every change here records a ruling of the CTO's, dated in its row, except those marked *the orchestrator's reading*, which await the CTO's confirmation.

| Change | Where | Decision |
|---|---|---|
| The log is started by an operator-only `POST /init` (gated by `SEAL_TOKEN` in every bootstrap phase) that appends nothing but the genesis, is idempotent and touches neither the seal floor nor the seal gate; its dependency on Azul's routing a §21 residual | Header, §7.1, §7.9, §21, §22 (D71) | D71, *the orchestrator's reading* |
| The first deployment recorded as deployment facts: Workers, account, commit and tag, the committed genesis, the first seal, staging run and torn down; the "not yet deployed" statements replaced | Header, §7.1, §7.8.1, §7.9.1, §22 (D70, D71) | D71 |
| The region `wnam` for the Durable Objects and the R2 buckets | §7.9.1, §22 (D71) | D71, the CTO (2026-12-10) |
| The zone's WAF Skip rule for only the log's hostnames; its availability cost a §21 residual | §7.9.1, §21, §22 (D71) | D71, the CTO (2026-12-11) |
| The mirror's push token a fine-grained token of the CTO's own account, limited to the mirror's contents, until a GitHub App per environment replaces it; its expiry and its tie to one account a §21 residual | §7.9.1, §21, §22 (D71) | D71, the CTO (2026-12-11) |
| The Workers' per-invocation CPU limits, with the staging measurements | §7.9.1, §22 (D71), Appendix A | D71, *the orchestrator's reading* |
| External-genesis mode: another tenant's log on the sequencer under its own binding and keys, with an unattested policy; RPL's mode unchanged, and an RPL genesis still forbidding the unattested phase | Header, §7.1, §7.8, §22 | D72, built at the CTO's request (2026-12-11); its rules *the orchestrator's reading* |
| Paging in three independent ways (a Tail Worker, a freshness check, an outside heartbeat on Healthchecks.io), one Slack webhook for every environment, the freshness check kept alongside the heartbeat; the publisher Worker's heartbeat in §7.3; the paging blind spots a §21 residual | Header, §7.1, §7.3, §7.9.2, §21, §22 | D73, the CTO (2026-12-10, 2026-12-11, 2026-12-14) |
| The paging thresholds: the freshness schedule, `EARLY_PAGE_MINUTES`, `CONSECUTIVE_FAILURES`, the weekly post, the repeat and quiet hours, `MAX_POSTS_PER_HOUR`, the heartbeat's period and grace and its `TIMEOUT_MS` | §7.9.2, Appendix A | D73, *the orchestrator's reading* |

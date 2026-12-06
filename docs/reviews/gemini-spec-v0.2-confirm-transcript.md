# Neon: confirmation round on SPEC.md v0.2
Same conversation as the v0.1 review (e5e5b0b8-bec3-4482-b3aa-4942d6474420), 2026-12-05

## User

<USER_REQUEST>
# Confirmation round: SPEC.md v0.2

Thank you, Neon. Your v0.1 review was excellent, and the CTO accepted essentially all of it. `SPEC.md` is now v0.2 (it's been pulled into this workspace). **Appendix B** maps each of your findings to its fix. Five findings touched earlier rulings, so the CTO ruled on them as D40–D44 (§22). One condition comes from the CTO: the global held-out budget (D44) must not create contributor friction, so reaching it rotates items and never locks anyone out (§16.7).

Please confirm, finding by finding, whether each fix resolves what you raised. Check especially:
- B1 (published ciphertext + VSS + SealCheck);
- B2 (two-key solve/grade split, honest semi-private scoping);
- B4 (image approval and revocation, release handshake, log before release);
- B5 (witness-quorum time);
- M2 (live N, dispatched-plan reveal, beacon after an irrevocable dispatch request);
- M4 (exposure at release);
- M10 (FVBench grading).

Then look for **anything the fixes newly broke or introduced**: contradictions, unsound new guarantees, parameters missing from Appendix A, and obligations that are now vacuous or impossible.

Write `docs/reviews/gemini-spec-v0.2-confirm.md` with:
- a table: finding ID | resolved / partially / not resolved | note;
- **New findings**, labelled NB*, NM*, Nm* (blocker / major / minor), each with section, problem, scenario and proposed fix;
- a one-paragraph verdict: is v0.2 ready to freeze for the Quint models, and if not, what's the minimal remaining set?

Don't edit any other file.
</USER_REQUEST>
<ADDITIONAL_METADATA>
The current local time is: 2026-12-05T23:03:11-08:00.
</ADDITIONAL_METADATA>

<details><summary>Thinking</summary>

Specification updated to version 0.2, requiring a systematic audit of all findings from B1 through N6. Focus centers heavily on cryptographic validations, specifically verifying that published ciphertext handling with verifiable secret sharing and seal checks, alongside the split-key grading mechanism, fully resolve the previously raised gaps.



</details>

**Tool call:** `{"name": "read_file", "args": {"EndLine": 800, "Path": "<workspace>/SPEC.md", "StartLine": 1}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:03:18-08:00
Completed At: 2026-12-05T23:03:18-08:00
Partial read (lines 1-640 of 640). Showing bytes 0-46080 of 57533 in this line range, truncated at the 46080-byte limit. To read the rest of this line range, call this tool again with the same StartLine and EndLine and ByteOffset=46080.
1: # Research Provenance Ledger: design specification
2: 
3: **Version 0.2 (draft) · 2026-12-05 · the CTO, with Claude (the orchestrator)**
4: 
5: This is a draft. v0.1 had one cross-model review (Neon, `docs/reviews/gemini-spec-v0.1.md`); this version applies its fixes. Appendix B maps each finding to its fix. Not frozen. It comes from the design brainstorm in `docs/brainstorm.html`, which keeps the decision history and diagrams. Where the two disagree, this document wins.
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
68: | Witnesses | Byzantine up to `f_wit` | Safety needs `f_wit < 2·P_k_wit − P_n_wit`; liveness needs at most `P_n_wit − P_k_wit` unavailable (§7.4) |
69: | Custodians | Byzantine up to `P_k_cust − 1` for secrecy | Availab
…[truncated]
```

</details>

**Tool call:** `{"name": "read_file", "args": {"ByteOffset": 46080, "EndLine": 640, "Path": "<workspace>/SPEC.md", "StartLine": 1}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:03:22-08:00
Completed At: 2026-12-05T23:03:23-08:00
Partial read (lines 1-640 of 640). Showing bytes 46080-57533 of 57533 in this line range.
ted | Quint |
493: | O22 | Global budget: graded held-out queries per item set ≤ `P_qhold_global` per period, across all identities; reaching it triggers rotation (never a refusal), and every identity keeps at least `P_qhold_floor` | Quint |
494: 
495: ### 20.1 Key vacuity witnesses (from review)
496: | Obligation | Must fail | Must pass |
497: |---|---|---|
498: | O1 | 1 declaration, 3 dispatches (pass, fail, overdue), result shows N = 1 | Shows N = 3 |
499: | O2 | Duplicate outcome; dispatch before declaration | Declaration → request → dispatch → outcome |
500: | O3 | Round public before the commitment's checkpoint time, appended in a later leaf | Round time > checkpoint time + skew |
501: | O4 | A 3-hop descendant of a retracted node left untainted | A node reachable only via `supports`, `cites` or `supersedes` stays untainted |
502: | O5 | Replayer is a rotated key of an ancestor's author | Independent key |
503: | O6 | Training on a trajectory from a held-out eval, or on an item of an active holdout | Fine-tuning on a retired holdout |
504: | O8 | Unaccounted share of 0.9 not flagged | Share ≤ `P_unaccounted_max`, disjoint receipts |
505: | O10 | Release to a revoked image; release before its record is in a checkpoint; replayed attestation | Fresh, logged, approved |
506: | O11/O12 | VM killed right after a release naming P, and a later run on P still marked clean | P marked exposed |
507: | O13 | `P_k_cust − 1` shares reconstruct anything | `P_k_cust` valid shares + 1 corrupted share: corruption detected, key recovered |
508: | O15 | A parameter change extending a frozen cap; the operator withholding ciphertext blocks the reveal | Reveal at the frozen deadline |
509: 
510: ## 21. Residual risks and open questions
511: 
512: **Residual risks (accepted, stated)**
513: - G4b can be spoofed within the tolerance.
514: - Creators know their items (XJ).
515: - **The operator can read semi-private problem prompts (XP).**
516: - API providers see what they're sent.
517: - TEE breaks under physical access (mitigated by D32).
518: - Image flaws until revoked (A-eval-image).
519: - Single-witness time during bootstrap.
520: - During custody bootstrap below 2 custodians, the operator can block held-out reveals (not disclosure seals).
521: - The operator can front-run before a receipt (XF).
522: - Compute on unaudited accounts.
523: - Lineage shape can de-anonymise contributors (Q6).
524: - Public-vs-hidden gap monitoring can be evaded.
525: 
526: **Open questions**
527: - Q3: field-level schema for results and findings (with §9).
528: - Q4: replayer pool and payment.
529: - Q6: coarsening the lineage DAG against de-anonymisation.
530: - Q7: post-quantum signatures.
531: - Q8: accepting off-platform results as self-reported.
532: - Q9: credit.
533: - Q10: custodian-owned API accounts for semi-private secrecy.
534: - Q11: the external replayer pool's composition.
535: 
536: Tombstones: Q1 was decided as D15; Q2 was resolved in §16; Q5 was resolved in §15.
537: 
538: ## 22. Decision log
539: 
540: | ID | Decision | By |
541: |---|---|---|
542: | D1 | Separate open-source repository; the engine stays private | the CTO |
543: | D2 | Operator honesty first; contributor defection is the main open design problem | the CTO |
544: | D3 | Log layer imported only after the engine's proof corpus freezes | the CTO |
545: | D4 | v1 = G1, G3, G4a, G5, G6; G4b experimental | the CTO |
546: | D5 | Hermetic runs required only for confirmatory; v1 record mode only | the CTO |
547: | D6 | Split custody of held-out material | the CTO |
548: | D7 | Partner condition | the CTO |
549: | D8 | Abstract identity; platform ADR separate | the CTO |
550: | D9 | All results exploratory for now; no stigma | the CTO |
551: | D10 | Optional preregistration ships early and quietly | the CTO |
552: | D11–D14 | Record-then-replay; recorded API responses; independent seal period; commitments public by count | the CTO |
553: | D15 | Licences: Apache-2.0 for code, CC-BY-4.0 for spec and docs | the CTO |
554: | D16–D19 | FVBench: prove-given-spec first; what experiments vary; languages; domains | the CTO |
555: | D20–D21 | Public and held-out splits with mutated classics; two-sided vacuity witnesses | the CTO |
556: | D22–D24 | Acceptance; planted-bug share; dogfood items | the CTO |
557: | D25 | The operator owns compute and provably can't leak (custodian-run evaluation rejected) | the CTO |
558: | D26 | Hidden tests | the CTO |
559: | D27 | Any API, exposures tracked, operator's keys | the CTO |
560: | D28 | 3-of-5 long-term custody; bootstrap smaller | the CTO |
561: | D29–D32 | Attested evaluation; operator holds no share; exposure tiers; leased confidential VMs | the CTO |
562: | D33 | Vendors trusted for secrecy; providers honest but imperfect | the CTO |
563: | D34–D37 | No indefinite delay; 30-day security disclosure; hazards still published; safety panel | the CTO |
564: | D38–D39 | Ontology of open DI research; core kinds plus an extension registry | the CTO |
565: | D40 | Ciphertext published to independent content-addressed storage (always for disclosure seals; for held-out items once `P_k_cust ≥ 2`); automated attested seal check; custodians store nothing and do no per-item human work | the CTO (v0.2 review) |
566: | D41 | Two-key solve/grade separation; grade environment has no egress; the semi-private tier's problem prompts are visible to the API-account owner, as stated | the CTO (v0.2 review) |
567: | D42 | A conflicted panel gets a zero-discretion default; longer staging needs an outside member | the CTO (v0.2 review) |
568: | D43 | Security and hazard seals posted under one-time keys, with sealed lineage; recipient lists committed, revealed at deadline; sensitive-run mode | the CTO (v0.2 review) |
569: | D44 | Global per-benchmark held-out budget; the 
…[truncated]
```

</details>

<details><summary>Thinking</summary>

Analyzing the updated protocol specification reveals several subtle contradictions and unresolved edge cases introduced in the recent patch revisions. Systematically evaluating these new mechanisms to isolate logic flaws and potential security loopholes.

Evaluating whether automated seal checks and custodian release conditions create a vulnerability during the bootstrap phase. The requirement for published ciphertexts before quorum risks deadlocking held-out reveals if operators withhold storage access.

Contradictions emerge regarding disclosure keys: protocol requirements dictate automated reconstruction during initial verification without witness dispatches, directly violating baseline release constraints. Furthermore, isolated verification runtimes risk egress vulnerabilities and replay attacks if ciphertext sources lack cryptographic binding to the sealing commitment.

Hash equality verification confirms data integrity against commitments but fails to validate schema authenticity, meaning random garbage passes decryption checks unless structural validation runs concurrently. Re-evaluating the 1-of-1 custodian bootstrap mechanism reveals a critical contradiction: published disclosure seals prevent suppression, yet isolated bootstrap parameters risk unverified payloads bypassing structural constraints if cryptographic binding lacks enforcement.

Zero fault tolerance in single-custodian configurations threatens availability during takedowns. Storage verification logic introduces a paradox: decentralized availability checks require fetching from independent mirrors, yet strict egress limits prevent runtimes from performing external network requests without violating isolation guarantees.

Local validation passes without requiring independent mirror distribution, allowing operators to bypass publication and delete data post-verification to trigger a availability hazard. Requiring runtimes to fetch ciphertexts directly from independent content-addressed mirrors via pinned TLS prevents this circumvention.

Pinning ciphertext fetches to independent storage mirrors during validation prevents local feeding exploits, yet introduces network permission conflicts with baseline execution restrictions. Reconciling this requires reconciling strict egress isolation rules with mandatory content retrieval guarantees.

Splitting execution into isolated solve and grade environments protects answer keys from exposure, yet leaves a critical gap in binding candidate outputs to grading inputs securely. Without explicit cryptographic piping between runtimes, the grade environment cannot verify the lineage of the evaluated payload.

Initial assumption that isolated grading environments securely evaluate candidate proofs overlooks critical data lineage gaps and severe confidentiality risks. Candidate outputs traversing plaintext boundaries between execution stages risk leakage of private problem statements, enabling operators to intercept transcripts and violate zero-knowledge tiers. Securing this transition demands cryptographically binding the generated proof to an attested ephemeral key while encrypting the payload in transit to prevent interception and man-in-the-middle output swapping.

Private-tier operator secrecy breaks entirely if solve environments output plaintext proofs or code that exposes held-out problem statements during handoffs. Unencrypted transitions additionally expose candidate outputs to interception and malicious tampering by operators. Encrypting the payload directly within the isolated runtime prior to egress prevents both information leakage and transmission-layer manipulation.

Encrypting the Solve VM output directly to an attested Grade VM public key resolves data lineage gaps and prevents operator interception. Bundling token metrics within this signed, encrypted payload preserves accounting accuracy without requiring external network access, though cross-tier mutations demand careful alignment with privacy guarantees. Evaluating witness collusion bounds next.

Calculating the median checkpoint timestamp with even-length witness sets reveals a vulnerability where Byzantine colluders distort time bounds. Averaging the middle elements when two honest and two compromised witnesses sign allows malicious nodes to shift the median timestamp arbitrarily, bypassing temporal safety guarantees.

Calculating witness median timestamps under even-length cosigner sets exposes a severe vulnerability where Byzantine colluders distort time bounds. Even-length thresholds permit colluding fractions to arbitrarily shift median timestamps beyond clock-skew tolerances, completely breaking temporal safety guarantees.

With $f=2$ Byzantine nodes in a 4-of-5 witness set, malicious actors control half the signatures and arbitrarily distort median timestamps. Correcting the fault tolerance threshold to $f \le 1$ traps the median between honest timestamps. Reviewing the image approval and revocation mechanics next.

Custodians checking revocation states locally before share release fails if revocation notices depend entirely on operator sequencers for ledger publication. Adversarial operators can suppress revocation transactions to force continued key releases to compromised runtimes. Decentralizing revocation propagation independently of primary sequencer inclusion prevents pre-receipt censorship vectors.

Relying on operator ledgers for revocation checks permits censorship and unauthorized key releases. Transitioning revocation propagation to out-of-band peer gossiping removes this dependency. 

Re-evaluating attestation nonces reveals that requiring distinct random challenges from multiple custodians breaks single-report generation. Utilizing a shared public beacon round as a unified freshness challenge resolves the multi-nonce dilemma while enforcing strict role-based key separation between execution tiers.

O10 permits releasing grading keys into solve images due to missing role bindings between measurements and key bundles. Unchecked parameter constraints across protocol sections create SLA reconciliation hazards, while holdout commitment verification lacks explicit root anchors within execution runtimes.

Host-controlled environments allow forging checkpoints unless the enclave explicitly verifies embedded witness cosignatures. Combining single-custodian revocation capabilities with Byzantine fault thresholds introduces a critical denial-of-service vulnerability where compromised custodians permanently disable active evaluations. Restricting immediate revocation to a quarantine state rather than absolute destruction preserves system availability against malicious actors.

Requiring single-custodian revocations to trigger immediate destruction creates critical availability hazards, necessitating a quarantine state with governance overrides. Section specifications contain an impossible requirement where blind witness nodes inspecting leaf contents violate zero-knowledge constraints, as standard transparency log architectures process only tree root hashes. Verifier-side validation must handle timestamp verification since cosigners lack access to unhashed payload data.

Independent temporal verification using public record timestamps replaces direct witness inspection, resolving the contradiction with transparency log zero-knowledge constraints. Conflicted panel disclosure rules lack designated recipient mechanisms when founders hold stakes, creating an unaddressed distribution loophole during default hazard triggers.

Unresolved recipient selection under default hazard triggers requires a pre-published static registry of vetted safety organizations to prevent ad-hoc manipulation. Parameter change governance protocols leave critical timing and operational limits exposed to operator overreach, necessitating mandatory custodian cosignatures for clock skew, beacon lag, and execution timeout parameters.

Parameter omissions in critical governance lists expose structural boundaries to operator tampering, allowing arbitrary threshold modifications that break timeout backstops and accountability caps. Unchecked identity provider centralization risks global held-out budget bypasses if operator-run verification lacks strict friction constraints.

Analyzing O22 and D44 reveals a fundamental mathematical impossibility: enforcing a guaranteed floor of queries per identity while capping total global queries per benchmark period creates an immediate resource deadlock when active identities exceed the global ceiling. Operator-minted Sybils or high contributor counts trivially violate this constraint, breaking the balance between global leak bounds and individual fairness guarantees.

Exhausting the global query ceiling forces automatic retirement and premature disclosure of held-out benchmark items. Without an infinite supply of expert-vetted replacements, depleting the fresh item pool creates an impossible trade-off between absolute availability and secure leakage bounds. Resolving this exhaustion vector requires explicit queueing or fallback policies when the replacement pool empties, overriding unconditional non-refusal guarantees.

Distinguishing between `P_qhold` and `P_qhold_floor` uncovers redundant constraints that enable provable resource deadlock when multiplying identity counts. Scoping identity checks globally requires a private oracle, breaking public verifiability; redefining these boundaries around pseudonymous keys resolves the verification gap.

Operator control over identity generation permits flooding the replayer pool with Sybil keys. Because dispute adjudication relies on beacon-selected replayers from this pool, majority consensus falls entirely to operator-controlled nodes, breaking dispute integrity and enabling malicious retractions.

Replacing majority-vote dispute adjudication with deterministic proof verification prevents operator capture of the replayer pool. Examining dispatch request mechanics reveals that sealing planned execution parameters alongside irrevocable commitments effectively prevents seed grinding, though synchronization dependencies between future beacon rounds and timeout bounds require strict validation.

Analyzing dispatch seed generation reveals a collision vulnerability: reusing declaration identifiers without unique request salts across identical beacon rounds produces deterministic seed reuse. Furthermore, decoupling planned dispatches from executed ones enables contributors to exploit seed grinding by selectively withholding requests until favorable outcomes appear locally, violating run-family completeness constraints.

Correcting the dispatch capacity parameter $N$ to encompass all planned slots across requests prevents incomplete runs from escaping accountability. Furthermore, tying the fallback timeout to the dispatch request timestamp rather than a nonexistent execution checkpoint prevents malicious operators from stalling timeouts indefinitely. Finally, sealing plan commitments directly against the original declaration hashes during custody verification prevents substitution attacks.

Discrepancies in plan commitments between declaration and dispatch stages break cross-tier integrity, requiring strict hash binding across protocol messages. Automated custodian release conditions rely on witnessed checkpoints containing outcome references rather than human verification to prevent premature key exposure. 

Concurrent executions naming the same provider in overlapping checkpoints create ambiguity around provider cleanliness definitions based strictly on checkpoint timestamps. Refining these temporal conditions prevents race conditions in multi-run exposure tracking.

Simultaneous checkpoint inclusions create temporal race conditions that misidentify provider exposure orderings. Relying on partial custodian sign-offs to trigger exposure statuses allows single malicious nodes to prematurely burn exposure limits and falsely taint clean providers.

Refining provider cleanliness checks to evaluate release timestamps against outcome checkpoints catches both simultaneous execution and overlapping slow runs. Pinning reference specifications, statement hashes, and toolchain versions within configuration policies ensures that simulation runs never substitute for formal inductive invariant proofs.

Adding `@[csimp]` to the forbidden attribute list strengthens defense-in-depth against compiler rewrite exploits. However, verifying exported theorem types definitionally against trusted reference binaries requires running checks in an isolated process to prevent malicious elaborators from overwriting disk assets. The lingering trace-subset phrasing needs general temporal alignment.

Line 411 requires updating to align safety and hyperproperty terminology. Cross-referencing checker timeout definitions reveals solid alignment across sections. However, examining execution modes uncovers a missing role assignment for sensitive run evaluation images.

The introduction of sensitive-run execution modes creates a protocol contradiction because evaluation image role definitions lack a dedicated sensitive category. Furthermore, enclave-sealed outputs for security research bypass operator visibility, yet no existing custody obligations cover this sealing path. Concurrently, publishing hazard findings under unlinkable one-time keys breaks public verification of conflict-of-interest bars before disclosure, creating an unresolvable contradiction between author anonymity and staging validation.

Author anonymity prevents preventive conflict checks at decision time, turning disclosures into retroactively verifiable violations exposed during unsealing. Semi-private tiers leak API billing metadata, while private tiers enforce strict zero egress once solve outputs are encrypted to grade enclaves.

Removing encryption keys and custodian verdicts in favor of public post-reveal re-checking and multi-vendor attested graders resolves prior custody bottlenecks. However, operator-controlled identity providers threaten dispute integrity by allowing Sybil flooding in replayer selection pools during dispute resolution. Adjusting billing requirements to mandate signed provider exports secures account attribution against unauthorized inflation.

Checking extension rules reveals that dataset evaluation edges correctly propagate taint while limiting contamination to downstream trajectories. Ensuring ontology edge extensions maintain strict cryptographic binding to prevent operators from weakening core verification thresholds.

Contamination propagation predicates require careful graph traversal handling where intermediary run nodes sit between trajectories and holdouts. Registry update mechanisms necessitate governance signatures to prevent extension schemas from undermining core taint enforcement rules. Finalizing structural audits reveals that witness quorum intersection and median-time accuracy obligations require explicit formalization within the log engine models.

Inspecting the governance quorum for retractions during bootstrap exposes a circular dependency if panel members overlap with custodians. Verifying retraction authorities requires ensuring that operator-independent quorums remain valid even under low-node bootstrap conditions.

Overlapping founder seats on the safety panel create a circular retraction authority during bootstrap, allowing internal operators to unilaterally override external work. Enforcing a mandatory threshold of non-operator members within the retraction quorum resolves this vulnerability. Cross-referencing parameter definitions in the appendix against body requirements confirms consistency across active constraints.

Parameter `P_release_sla` remains orphaned in Appendix A without active references across operational sections, indicating a dead variable from prior revisions. Verifying parameter utilization maps confirms complete coverage for all other operational limits, concluding the structural parameter audit.

Reviewing parameter bounds reveals an invariant vulnerability where `P_hazard_default` lacks an upper limit constraint relative to `P_hazard_cap_max`, potentially allowing default thresholds to exceed maximum capacity caps. Furthermore, cross-referencing Appendix A against the body text exposes an orphaned review-ID artifact remaining inline at line 332, alongside an unindexed stub section for records.

Cross-referencing type definitions reveals orphaned identifiers like `CustodianReveal` missing explicit section bindings and `D6` lacking body citations. Resolving minor threshold nomenclature discrepancies between §16.2 and §21 ensures `P_k_cust < 2` aligns consistently across bootstrap provisions. Examining dispatch sealing rules during 1-of-1 bootstrap uncovers an ambiguity regarding whether planned ciphertexts require independent publication or operator retention.

Contradictions surface between dispatch budget enforcement and rotation guarantees. Custodian rejection checks enforcing global limits directly conflict with rotation rules specifying unblocked contributor access.

Resolving the budget exhaustion ambiguity requires specifying whether dispatches queue during fresh pool depletion or trigger hard refusals.

The collusion bound for the 4-of-5 witness set allows two Byzantine signers, compromising the median timestamp calculation because half the cosignatures are maliciously forged. Sorting these timestamps lets compromised nodes manipulate the median arbitrarily to break temporal invariants. Tightening the fault tolerance threshold to restrict Byzantine nodes strictly below half the signing quorum traps the median securely between honest timestamps.

Integrating the median-time accuracy theorem into the formal specifications of the log engine framework. Addressing the unencrypted handoff between execution enclaves where outputs cross plaintext boundaries. Securing this pipeline requires cryptographically binding generated proofs to attested ephemeral keys while encrypting payloads directly within isolated runtimes prior to egress to prevent interception and leakage of private held-out problem statements.

Enforcing encrypted handoffs via mutually attested ephemeral keys prevents plaintext candidate outputs from leaking across execution boundaries. Resolving mirror availability requirements within seal checks stops operators from locally feeding ciphertexts during validation.

Unchecked role bindings in image definitions permit solve enclaves with active network egress to request grading-key shares, bypassing isolation guarantees. Furthermore, local storage ingestion during seal checks enables operators to process files without independent mirror verification and subsequently purge local data to induce permanent availability failures. Resolving these vectors requires binding key shares strictly to role-specific image measurements and mandating TLS-pinned content retrieval from independent mirrors prior to accepting disclosures.

Hash-only witnesses checking record beacon rounds directly violate transparency log privacy constraints. Shifting temporal verification duties from witnesses to verifiers, replayers, and custodians resolves this contradiction. Simultaneously, infinite global query ceilings combined with mandatory individual floors create an impossible resource deadlock during replacement pool exhaustion, necessitating explicit queueing overrides.

Mathematical analysis of query limits exposes a pigeonhole contradiction where guaranteed individual floors exceed the global capacity ceiling under active identity scaling. Furthermore, depleting the fresh held-out item pool prevents reconciling absolute non-refusal guarantees with strict leakage bounds. Resolving this resource deadlock requires prioritizing security invariants over unconditional non-refusal policies when capacity limits are reached.

Refining query limits to prioritize security invariants over unconditional non-refusal guarantees during pool exhaustion. Re-evaluating identity floors against global caps to prevent pigeonhole deadlock under active scaling. Operator-controlled identity providers still threaten dispute integrity by enabling Sybil floods during majority-vote replayer selection, requiring deterministic proof verification instead of consensus-based retractions.

Replacing majority-vote dispute adjudication with deterministic proof checks and institution-backed verifiers prevents operator capture of the replayer pool via Sybil flooding. Additionally, decoupling image revocation distribution from the primary operator ledger removes censorship vectors that could otherwise force key releases to compromised execution runtimes.

Operator-controlled sequencers can censor direct revocation filings, leaving custodians blind to compromises while they continue releasing shares. Concurrently, allowing single custodians to immediately revoke active execution images introduces a severe denial-of-service vulnerability where a malicious actor paralyzes the entire verification pipeline. Requiring peer gossip channels to bypass sequencer censorship alongside multi-custodian quorum overrides for quarantines prevents both attack vectors.

Concurrent executions landing within identical checkpoint windows create timestamp collisions that incorrectly clear provider exposure statuses under current clean definitions. Aborted release requests further risk burning execution budgets without actual payload decryption. Resolving these race conditions requires bounding cleanliness checks strictly against actual execution query timestamps rather than shared seal windows, and standardizing exposure counts to match valid decryption thresholds.

Dispatch specifications leave four vulnerabilities involving un-dispatched slots evading scope counts, seed collisions under identical beacon rounds, uninitialized timeout triggers, and missing plan commitment checks during registration. Contributors can exploit these gaps by committing large planned capacities, locally computing optimal seeds without launching trailing dispatches, and swapping plans post-registration. Securing these pathways requires binding capacity limits strictly to declared plans, enforcing unique request salts, and validating plan hashes at initial custody check.

Unregistered dispatch slots and incomplete execution counts allow providers to evade scope limits while manipulating seed generation. Mixing unique request salts into seed hashes and binding declared plans to registration commitments closes these exploitation vectors. Furthermore, omitting critical parameters like execution timeouts and clock skew limits from governance protection enables operators to manipulate structural boundaries unilaterally.

Exposing critical parameters like execution timeouts and accountability caps to operator tampering allows neutering core safety invariants. Moving these variables under mandatory custodian cosignatures prevents unilateral boundary manipulation. 

Sensitive-run execution modes bypass operator visibility through enclave-sealed outputs, yet lack defined image roles and direct-to-mirror publishing protocols. Establishing dedicated sensitive image categories and explicit sealing mechanisms secures these research workflows without operator interception.

Unspecified sensitive-run execution modes present a gap in image role definitions and mirror-publish workflows, risking unapproved boots or unsealed output interception. Simultaneously, initialization rules for retraction quorums during bootstrap permit operator founders to unilaterally override safety panels unless quorum requirements explicitly mandate external custodian participation.

Conflicted safety panels during default hazards lack designated recipient mechanisms without a pre-published registry. Unlinkable one-time keys prevent preventive conflict checks, turning those violations into retroactively detectable events upon author linkage unsealing.

Unreferenced variables in appendix schedules and dangling type identifiers in early sections indicate specification bloat requiring cleanup or explicit cross-referencing. Verification property phrasings need updating to reflect generalized temporal trace models, and threshold nomenclature requires consistent alignment across operational chapters. Finally, data lineage graph traversals for contamination propagation and enclave-side checkpoint verification logic require precise formal boundary definitions.

Enforcing host-supplied root verification against pinned witness keys during freeze passes. Cross-referencing findings table metrics confirms residual partial statuses on witness bounds and mirror validations.

Witness quorum intersection constraints require fault tolerance thresholds strictly below half the signing set size to prevent median timestamp manipulation. Transparency log zero-knowledge restrictions conflict with direct payload checks, requiring verifier-side timestamp validation. 

Governance parameters remain vulnerable to operator tampering due to critical omissions from custodian cosignature lists. Furthermore, reliance on operator-run identity providers threatens dispute integrity unless identity verification paths are decentralized.

Transitioning to global query budgets creates an unsatisfiable mathematical conflict when individual usage floors exceed global ceilings alongside empty replacement pools. Dispute voting remains vulnerable to Sybil manipulation, and identity metrics require rebinding from private profiles to explicit keys. 

Addressing Day-Zero target leakage through salted commitments and sealed lineages proves effective, yet sensitive-run execution modes still lack formal evaluation image roles and explicit sealing obligations. While dispatch limits and beacon sequencing improve flow integrity, tracking raw dispatches instead of planned counts, omitting request identifiers from seed hashes, and anchoring timeouts to checkpoints rather than requests leave residual exploitation vectors. Enforcing strict output sanitization successfully secures evaluation grades, but simultaneous checkpoint releases still fail to prevent race conditions in concurrent execution windows.

Unresolved threshold ambiguities regarding exposure counting for partial custodian releases permit potential edge-case exploits. While multi-vendor attested graders and mirror decentralization successfully eliminate prior single-point vulnerabilities, operator Sybil threats persist within dispute voting mechanisms. Ontology graph traversals and inductive invariant tooling achieve full formalization, though residual tracking parameters require explicit parameter change list integration.

Audit findings reveal partial resolution status across several requirements, with core verification properties and proof closures successfully established while leaving specific edge obligations open. Founder overlap on safety panels introduces a bootstrapping vulnerability for retraction quorums, and a leftover parameter persists in the appendix without active body references.

Audit matrices verify CTO rulings across operational sections while clarifying artifact mappings and score gap interpretations. Residual structural cleanups require citing remaining uncited type identifiers and standardizing joint TEE attestation criteria before freezing version specifications.



</details>

**Tool call:** `{"name": "write_file", "args": {"Content": "# Confirmation Round: Research Provenance Ledger (`SPEC.md` v0.2)\n\n**Reviewer:** Gemini \u00b7 **Target:** `SPEC.md` v0.2 (2026-12-05) \u00b7 **Prior review:** `docs/reviews/gemini-spec-v0.1.md`\n\n---\n\n## Finding-by-Finding Confirmation\n\n| Finding ID | Status | Note |\n|---|---|---|\n| **B1** | **partially** | D40 (published ciphertext, VSS, `SealCheck`) solves the core operator-veto and corrupted-share issues. However, `SealCheck` runs on an operator VM without requiring custodians or TLS-pinned `SealCheck` to verify the ciphertext is actually on an *independent* mirror (re-opening B1), contradicts O10's `Dispatch` requirement, and proves hash match rather than semantic validity for manual seals (`NB3`). |\n| **B2** | **partially** | D41 (two-key solve/grade split, zero-egress Grade VM, honest Semi-private scoping / XP) fixes the API dashboard and in-VM answer-key leaks. However, the Solve\u2192Grade handoff is neither encrypted nor mutually attested \u2014 leaking Private-tier candidate outputs to the operator and allowing tampering \u2014 and the grading bundle needs the pinned reference spec (`NB2`). |\n| **B3** | **partially** | \u00a74 splits witnesses/custodians and \u00a77.4 fixes the non-equivocation bound (`f_wit < 2\u00b7P_k_wit \u2212 P_n_wit`). However, that bound is too loose for \u00a77.2's new median timestamp `T_ckpt`, which breaks unless `2\u00b7f_wit < P_k_wit` (`NB1`). |\n| **B4** | **partially** | `EvalImageApproval`, `EvalImageRevocation`, `report_data` binding, log-before-release, and `HoldoutCommit` inclusion checks resolve most of B4. Remaining gaps: O10 omits `EvalImage.role \u2194 key_bundle` binding and conflicts with `SealCheck` (`NB3`), `EvalImageRevocation` is censorable via the sequencer and vulnerable to 1-custodian Byzantine DoS (`NM2`), and \u00a716.4 step 4 omits witness-key verification of the inclusion checkpoint (`Nm3`). |\n| **B5** | **partially** | Witness-quorum `T_ckpt` and`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:08:45-08:00
Completed At: 2026-12-05T23:08:47-08:00
Created file.
```

</details>

**Tool call:** `{"name": "run_command", "args": {"CommandLine": "git status --short", "WaitMsBeforeAsync": 5000, "toolSummary": "Check git status"}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T23:08:52-08:00
Completed At: 2026-12-05T23:08:52-08:00
Command exited with code 0.

Command output:
?? docs/reviews/gemini-spec-v0.2-confirm-prompt.md
?? docs/reviews/gemini-spec-v0.2-confirm.md

```

</details>

## Neon

I have completed the confirmation round on [SPEC.md](<workspace>/SPEC.md) v0.2 and written the full report to [gemini-spec-v0.2-confirm.md](<workspace>/docs/reviews/gemini-spec-v0.2-confirm.md).

### Summary

- **v0.1 Finding Confirmation:** All 35 findings from [gemini-spec-v0.1.md](<workspace>/docs/reviews/gemini-spec-v0.1.md) are audited finding-by-finding in the table: 18 are cleanly **resolved** (including M3, M5, M7–M10, M12–M13, m2–m3, m5–m7, N1–N6) and 17 are **partially** resolved due to subtle bugs introduced by the v0.2 mechanisms.
- **5 New Blockers (`NB1`–`NB5`):**
  - **NB1:** Witness-quorum median time `T_ckpt` (§7.2) breaks under the stated collusion bound `f_wit < 2·P_k_wit − P_n_wit` (for 4-of-5, `f_wit = 2` colluding witnesses are 50% of the quorum and can drag the median arbitrarily); safety needs `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`.
  - **NB2:** Unencrypted, unauthenticated Solve-VM → Grade-VM handoff (§16.4 step 5) leaks Private-tier candidate outputs to the operator and allows output tampering; grading bundle also needs the pinned reference spec.
  - **NB3:** `SealCheck` (§15, §16.2) does not verify ciphertext availability on an *independent* mirror (re-opening B1), contradicts O10's `Dispatch` requirement, and O10 omits `EvalImage.role ↔ key_bundle` binding.
  - **NB4:** §7.6 line 186 contradicts §3 / C2SP `tlog-witness` ("sees only hashes") by requiring witnesses to reject checkpoints containing past drand rounds.
  - **NB5:** O22 is mathematically unsatisfiable whenever active identities `M · P_qhold_floor > P_qhold_global` or the fresh held-out replacement pool empties (and contradicts §16.4's over-budget refusal wording).
- **6 New Major (`NM1`–`NM6`) & 3 New Minor (`Nm1`–`Nm3`):** Covering operator-Sybil capture of §12.3 `Dispute` majority votes and O7 scoping (`NM1`), sequencer censorship and 1-custodian Byzantine DoS on `EvalImageRevocation` (`NM2`), O12 same-checkpoint/overlapping-run concurrency races (`NM3`), `DispatchRequest.planned_n`/seed-collision/O21-anchor/`plan_commit` holes (`NM4`), omitted critical parameters in §7.5 (`NM5`), unspecified sensitive-run mode `EvalImage` role/sealing (`NM6`), bootstrap `P_k_retract` quorum (`Nm1`), E6 default recipient list & retroactive O18 (`Nm2`), and residual hygiene (`Nm3`, including unused `P_release_sla` and an inline `(M3)` tag at line 332).
- **Verdict:** Very close, but not quite ready to freeze for Quint; one tight v0.3 cleanup pass resolving `NB1`–`NB5` and `NM1`–`NM6` (no further architectural pivots needed) will make the spec cleanly freeze-ready.

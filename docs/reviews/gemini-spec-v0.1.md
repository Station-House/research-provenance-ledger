# Cross-Model Design Review: Research Provenance Ledger (`SPEC.md` v0.1)

**Reviewer:** Gemini · **Target:** `SPEC.md` v0.1 (2026-12-05) · **Context:** `docs/brainstorm.html`

This review audits the soundness of guarantees G1–G6, the §5.1 operator honesty statement, §15 disclosure rules (E1–E7), §16 attested evaluation, §8 ontology, §18 FVBench, §20 formal obligations (O1–O15), and internal consistency. Where a settled CTO decision (`D*`) is unsound as currently realized, it is called out explicitly.

---

## Blockers

These are unsound guarantees, cryptographic/protocol breaks, or direct internal contradictions that must be resolved before freezing the spec and writing Quint/Lean models.

### B1 — Operator-held ciphertext and unverified sealing give the operator (or author) a unilateral kill-switch over E2 automatic reveal and holdout reveal

- **Sections:** §5.1, §15 (E2), §16.2, §16.8, §20 (O13, O15), §22 (D30, D34, D36).
- **Problem:** Under §16.2 (D30), *the operator holds the ciphertext*, and under §16.8, *"the operator publishes the committed ciphertext and custodians publish their shares."* E2 relies on this same custody machinery to guarantee automatic reveal at `P_disclosure` / `P_hazard_cap`. Because the operator is modelled as adversarial for integrity and suppression (§4), making the operator the sole holder of the ciphertext breaks E2, §5.1 ("can't delay disclosure past a class cap"), O13, and O15.
  A companion gap exists on the sealing side: §16.2 has the author's local client encrypt and Shamir-split the key with no Verifiable Secret Sharing (VSS) and no proof that the shares reconstruct a key that decrypts the committed ciphertext to the committed plaintext digest. A malicious or buggy author can silently break automatic reveal at creation time.
  *(Critique of settled decision D30: Keeping the ciphertext private to the operator was intended to stop `P_k_cust` colluding custodians from reading held-out items without the operator, especially during 1-of-1 bootstrap. That trades secrecy against a broken `A-custody` for a unilateral operator veto over reveal — directly contradicting D34/D36/E2.)*
- **Scenario:**
  1. *Operator suppression (E2):* A researcher discovers a lucrative capability or an embarrassing flaw in Stationhouse's stack and seals it under E5. At `P_hazard_cap`, the custodians publish their key shares, but the operator deletes or withholds the ciphertext. The finding is suppressed forever; O15 fails.
  2. *Author suppression (E2):* An author creates a `DisclosureSeal` under E4/E5, sends corrupted or inconsistent Shamir shares to custodians (or encrypts random bytes), and publishes a fake commitment. At the cap, reconstruction fails or yields garbage.
  3. *Bootstrap loss (D28):* During 1-of-1 bootstrap (§16.8), if the lone custodian goes offline or receives a legal takedown order, neither held-out items nor E2-delayed findings can ever be revealed.
- **Proposed fix:**
  1. **Decouple ciphertext availability from the operator.** For E2 delayed disclosure (always) and for held-out items whenever `P_k_cust ≥ 2`, either publish the ciphertext to public/mirrored content-addressed storage (secrecy already relies on `A-custody`: `< P_k_cust` colluding custodians) or erasure-code/replicate the ciphertext across custodians so any `P_k_cust` custodians can publish both ciphertext and shares even if the operator disappears or censors.
  2. **Forbid 1-of-1 custody for E2.** During 1-of-1 bootstrap on held-out evals, document explicitly that secrecy-vs-availability against both the operator and a solo custodian is a 2-of-2 tradeoff; do not use 1-of-1 for anti-suppression (E2).
  3. **Require verifiable sealing.** Use Feldman/Pedersen VSS (or PVSS) plus committing AEAD (e.g., AES-GCM-SIV or HMAC-bound AEAD) and either an attested sealing enclave or a ZK proof verifying that the shares are consistent, decrypt the replicated ciphertext, and match the salted plaintext commitment before custodians countersign `HoldoutCommit` or `DisclosureSeal`.

---

### B2 — D27 (Operator's API keys + "Any API") and single-key/single-VM sealing break the §5.1 / D25 operator-secrecy guarantee

- **Sections:** §4, §5.1, §6 (`A-zdr`), §16.1 (D25), §16.2, §16.3, §16.5 (D27), §16.6 (XM), §18.1 (D17).
- **Problem:** §5.1 and D25 state that the adversarial operator cannot read held-out material or answer keys. Yet §16.5 (D27) states: *"Any API may be used and exposures are tracked. API calls use the operator's keys, not contributors' own,"* and §6 states that `A-zdr` is *"not a gate."*
  *(Critique of settled decision D27: D27 closes contributor fake-endpoint attacks (XM), but it is **unsound** against an adversarial operator for the Semi-private tier.)*
  Compounding this, §16.2 encrypts *"the item, hidden tests and answer key"* under a single Shamir-split key, and §16.3 runs the harness (which is a contributor-varied experimental knob under D17!) inside the same VM that holds the decrypted material and has API egress.
- **Scenario:**
  1. *API dashboard extraction:* An adversarial operator runs a Semi-private evaluation using its own OpenAI, Anthropic, Bedrock, Vertex, or OpenRouter API key. Because the operator owns the API account, it enables prompt/completion logging (or stored completions / invocation logs) in the provider's console — or configures an obscure/colluding endpoint since "Any API may be used" — and reads every held-out problem prompt directly from its API dashboard without breaking the TEE or colluding with custodians.
  2. *Answer-key exfiltration via single-phase VM:* Because the item, hidden tests, and answer key share one key and one VM where the contributor's harness runs, a malicious contributor harness (or operator submission) reads the decrypted hidden tests / answer key from VM memory and either solves the task trivially or encodes them into outgoing API calls.
- **Proposed fix:**
  1. **Two-key, two-phase enclave separation.** Encrypt `(problem_prompt + given_tests)` and `(hidden_tests + answer_key)` under two distinct threshold keys. Run the contributor's untrusted harness/agent in a **Solve VM** that receives *only* the problem prompt + given tests (and allowed API egress). Pass only the candidate submission artifact to a separate **Grade VM** that receives the hidden tests + answer key and has **zero network egress**.
  2. **Scope §5.1 / D25 honestly across exposure tiers.** Only the **Private tier** (open weights inside the enclave, zero external egress) achieves TEE-grade secrecy against the operator for problem prompts. For the **Semi-private tier**, either: (a) narrow §5.1 explicitly to guarantee operator secrecy for *hidden tests and answer keys* only (not problem prompts sent to operator-owned API accounts), **or** (b) restrict Semi-private evaluations to custodian-vetted ZDR endpoints using custodian/trustee-owned API accounts where account-owner prompt logging is technically disabled.

---

### B3 — Mathematical contradiction in the witness collusion bound (§4 vs. §7.2) breaks G1's threat model

- **Sections:** §4 (line 65), §6, §7.2 (lines 144–145), Appendix A (`P_k_wit / P_n_wit`).
- **Problem:** §4 lumps witnesses and custodians into one row: `Witnesses, custodians | Up to P_k − 1 may collude | Equivocation, leaking`. Meanwhile §7.2 correctly notes that two inconsistent cosigned checkpoints require the sequencer plus `2·P_k_wit − P_n_wit` witnesses, and Appendix A cites the engine's 4-of-5 witness threshold.
  `P_k_wit − 1` is strictly greater than or equal to `2·P_k_wit − P_n_wit` whenever `P_k_wit < P_n_wit`. Thus the threat model in §4 permits enough colluding witnesses to equivocate! (Additionally, `P_k` is not a defined parameter in Appendix A.)
- **Scenario:** With `P_n_wit = 5` and `P_k_wit = 4`, §4 allows `P_k_wit − 1 = 3` colluding witnesses (`W1, W2, W3`). The adversarial operator signs Checkpoint A with `{W1, W2, W3, W4}` (4 signatures) and conflicting Checkpoint B with `{W1, W2, W3, W5}` (4 signatures). Both are valid `4-of-5` cosigned checkpoints; G1 split-view prevention fails within the stated threat model. (For 3-of-5 witnesses, even *one* colluding witness breaks G1!)
- **Proposed fix:**
  1. Separate **Witnesses** and **Custodians** into distinct rows in §4 and add an explicit `A-witness` assumption in §6.
  2. State the witness safety collusion bound strictly as **`f_wit < 2·P_k_wit − P_n_wit`** (for 4-of-5, `f_wit ≤ 2` for safety, and `f_wit ≤ P_n_wit − P_k_wit = 1` if liveness under crash/Byzantine faults is also required; for BFT-style `f` tolerance in both safety and liveness, `P_n_wit ≥ 3f + 1` and `P_k_wit ≥ 2f + 1`).
  3. Replace the undefined symbol `P_k` with `P_k_wit` and `P_k_cust`.

---

### B4 — Unspecified `EvalImage` governance, missing rollback/channel-binding protections, and sequencer censorship of `CustodianRelease` break attested evaluation

- **Sections:** §5.1, §16.3, §16.6 (XO), §20 (O10, O11).
- **Problem:** §16.3 relies on custodians automatically releasing key shares to "approved measurements" (`EvalImage`) and logging `CustodianRelease { holdout_id, measurement, attestation_digest }`. Four critical protocol elements are absent:
  1. **Who approves `EvalImage`?** The spec never states how an `EvalImage` becomes "approved." If the operator registers `EvalImage` on its own ledger and custodians trust ledger entries, the operator can approve a backdoored image.
  2. **No image revocation / rollback protection.** If `EvalImage` v1 has a newly discovered sandbox escape or proxy bug and v2 patches it, there is no revocation protocol stopping the operator from booting v1 and getting fresh key shares for new held-out items.
  3. **No attestation channel binding, freshness, or ciphertext verification.** §16.3 does not bind an ephemeral enclave public key and a custodian-chosen freshness nonce into hardware attestation `report_data`, nor specify verifying `H(ciphertext) == ciphertext_digest` and `H(plaintext || salt) == plaintext_commit` against a witnessed checkpoint inside the enclave.
  4. **Operator censorship of `CustodianRelease` & missing `dispatch_ref`.** Because the operator runs the sequencer, it can refuse to include a custodian's `CustodianRelease` record before issuing a receipt (§5.1). And `CustodianRelease` has no `dispatch_ref` tying it to a logged, budget-checked `Dispatch`.
- **Scenario:**
  1. *Hidden unlimited holdout queries:* The operator boots a legitimate attested VM, requests shares from `P_k_cust` custodians, receives the shares, and drops the custodians' `CustodianRelease` submissions before issuing receipts. The operator runs unlimited off-ledger evaluations (and leaks/overfits) with zero entries in the exposure ledger (breaking O7, O11, O12, and `P_exposure_max`).
  2. *MitM / replay / rollback:* Without RA-TLS / `report_data`-bound ephemeral keys and nonces, the operator intercepts shares on the host network or replays a quote; or after a vulnerability is found in `EvalImage` v1, the operator boots v1 to extract newly committed holdouts.
- **Proposed fix:**
  1. **Multi-party `EvalImage` governance & revocation:** Require `≥ P_k_cust` custodians to sign `EvalImageApproval { measurement, source_commit, activation_time }` after independent reproducible-build verification and audit, and allow any single custodian (or threshold) to immediately revoke a compromised measurement via a custodian-signed revocation list checked before every share release.
  2. **Cryptographic share-release handshake:** Require the enclave to generate an ephemeral keypair `(pk_e, sk_e)` inside the TEE and embed `H(pk_e || nonce || dispatch_ref || holdout_id)` in hardware `report_data`. Custodians encrypt shares to `pk_e` only after verifying (a) unrevoked approved measurement, (b) fresh nonce, (c) a witnessed, mirrored `Dispatch` within `P_qhold`, and (d) that the enclave measures the full immutable rootfs/harness/proxy (e.g., via dm-verity root hash baked into initrd, not host-mounted code).
  3. **Log-before-release (or independent custodian log):** Custodians must see their `CustodianRelease { dispatch_ref, holdout_id, declared_api_providers, measurement, attestation_digest }` included in a witnessed, mirrored checkpoint (or append it to a custodian-witnessed log) *before* transmitting the encrypted share.
  4. **In-enclave commitment check:** The enclave must verify the `HoldoutCommit` record (via Merkle inclusion against a custodian-supplied witnessed checkpoint) and verify both `H(ciphertext)` and `H(plaintext || salt)` before running.

---

### B5 — Absence of authenticated wall-clock timestamps breaks G1 (no backdating), G6, O3 (beacon unpredictability), and O15 (disclosure caps)

- **Sections:** §5 (G1, G6), §5.1, §7.1–§7.3, §7.6, §15 (E1, E2), §20 (O3, O15).
- **Problem:** C2SP `tlog-tiles` / `tlog-checkpoint` proves append-only *ordering* (`index i < index j`), not wall-clock time. §7 never specifies how timestamps are generated, attested, or verified. If timestamps are operator-supplied fields inside records (or unchecked extensions), an adversarial operator can fabricate them at will. Similarly, O3 ("the beacon round comes strictly after the relevant seal") is unsound if evaluated in log order rather than against authenticated real time.
- **Scenario:**
  1. *Defeating E2 / O15 via postdating:* The operator creates a `DisclosureSeal` for a finding and sets `created = 2099-01-01`. Every check of `reveal ≤ created + cap(class)` passes while suppressing the finding for 73 years.
  2. *Defeating G6 / freshness / XF via backdating:* The operator commits a newly written held-out item today with a backdated timestamp prior to Model X's training cutoff, falsely claiming freshness.
  3. *Defeating O3 via beacon grinding:* The operator waits for drand round `r` to publish globally, selects a favorable declaration/seed knowing `r`, seals the declaration at log leaf 100, and appends beacon round `r` at leaf 101. Log order shows "beacon after seal," yet the beacon was completely known before the declaration.
- **Proposed fix:**
  1. Mandate C2SP `cosignature/v1` witness timestamps on every checkpoint and define a checkpoint's canonical time `T_ckpt` as the median (or upper/lower quorum bound) of `P_k_wit` witness cosignature timestamps, checked by witnesses against a bounded clock-skew parameter `P_clock_skew` (add to Appendix A).
  2. Define all protocol deadlines (`P_mmd`, `P_disclosure`, `P_hazard_cap`, `P_reveal`, `P_run_timeout`) strictly against `T_ckpt` (or drand round numbers), never operator-asserted timestamps.
  3. State O3 formally as `drand_round_time(r) > T_ckpt(seal) + P_clock_skew`, and bound `r` above by `T_ckpt(seal) + P_beacon_lag` (add `P_beacon_lag` to Appendix A) so the operator cannot stall confirmatory runs by naming a beacon round years in the future.

---

### B6 — Direct contradiction between E6 (Conflict Bar) and D37 (Bootstrap Safety Panel)

- **Sections:** §15 (E5, E6, D37), §22 (D37, E1–E7).
- **Problem:** E6 mandates: *"nobody with an interest in a finding (authors, or founders with a financial interest) decides its disclosure. Founders' own work gets no special path."* Immediately below, D37 defines the bootstrap safety panel as: *"the CTO and the CEO for now."*
  *(Critique of settled decisions E6 + D37: Together they are inconsistent during bootstrap.)*
- **Scenario:** During bootstrap, either the CTO/CEO authors a hazardous finding, or an external contributor discovers a hazard/vulnerability affecting Stationhouse's models, infrastructure, or commercial interests. Under E6, both members of the safety panel are conflicted out. No fallback authority exists in the spec: either E6 is violated (founders decide anyway) or E5 deadlocks.
- **Proposed fix:** Define a deterministic, zero-discretion fallback whenever E6 disqualifies the safety panel (e.g., default immediate public release, or automatic delegation to a pre-designated independent safety advisor / custodian quorum under a fixed schedule). Better still, require at least one independent external member on the safety panel before E5 staged hazard disclosure is enabled.

---

### B7 — `ParamChange` (§7.4) has no signer governance or hard bounds, allowing the operator to nullify E2/O15 and audit parameters

- **Sections:** §5.1, §7.4, §15 (E2), §20 (O15).
- **Problem:** §7.4 states only: *"Signed `ParamChange` records take effect at least `P_param_delay` seals after they are sealed."* It never specifies *whose* signatures are required, imposes no protocol-level ceilings/floors, and does not state whether changes apply retroactively to already-sealed items.
- **Scenario:** An adversarial operator signs a `ParamChange` setting `P_hazard_cap = 100 years`, `P_reveal = 100 years`, `P_rep[*] = 0`, or `P_param_delay = 0`, waits `P_param_delay` seals, and suppresses all subsequent disclosures or disables replication while technically obeying §7.4 and O15.
- **Proposed fix:**
  1. Require multi-party cosigning (e.g., `P_k_cust` custodians or external governance keys, never the operator alone) for security- and disclosure-critical `ParamChange` records.
  2. Encode hard protocol-level invariants (e.g., `P_disclosure ≤ 30 days`, `P_hazard_cap ≤ P_hazard_max_const`, `P_param_delay ≥ P_param_delay_min`, `P_rep[G4a] ≥ P_rep_min`).
  3. Explicitly require that `cap(class)` and `P_reveal` are frozen at an item's `T_ckpt(created)` time and cannot be extended by any later `ParamChange`.
  4. Add a formal obligation in §20 covering `ParamChange` authorization, activation delay, hard bounds, and non-retroactivity.

---

### B8 — Operator-controlled `IdentityProvider` and private `identity_ref` break O7 verifiability and allow zero-cost operator Sybils against O5 and O7

- **Sections:** §4, §6 (`A-id`), §17, §20 (O5, O7).
- **Problem:** §17 defines `IdentityProvider.attest(key) -> identity_ref` as a *private* binding, allows one live key per `(identity, scope)`, and points to Stationhouse's own platform identity (ADR-001) as the concrete implementation. Two soundness failures follow:
  1. **O7 ("Holdout queries per identity ≤ `P_qhold`") is publicly unverifiable** as stated. Because public records carry only pseudonymous keys and `identity_ref` is private, neither readers nor custodians can tell whether 20 pseudonymous keys belong to 20 identities or 1 identity across scopes/rotations.
  2. **Zero-cost Sybils for an adversarial operator.** If Stationhouse operates the `IdentityProvider`, `P_sybil` imposes cost only on outside contributors, not on the adversarial operator (§4).
- **Scenario:**
  1. *Bypassing `P_qhold` (O7):* An adversarial operator mints 50 fresh pseudonymous keys (or lets a favored contributor open 50 scopes), multiplying their holdout query budget by 50× to adaptively overfit a held-out benchmark without tripping any public ledger check.
  2. *Bypassing replayer independence (O5):* The operator mints fake replayer keys not appearing in a target's lineage to rubber-stamp fabricated replications or dilute the honest replayer pool.
- **Proposed fix:**
  1. Add an explicit assumption (or strengthen `A-id`) that the `IdentityProvider` is **independent of the operator** (or publicly verifiable against external anchors, e.g., ZK proofs of distinct GitHub/external-anchor accounts with a public nullifier per `(anchor, benchmark, period)` as in Rate-Limiting Nullifiers / Semaphore).
  2. Use scope-free per-benchmark epoch nullifiers for `P_qhold` so custodians and public verifiers can verify O7 cryptographically without learning `identity_ref`, and close O5 over `link(prev_key, new_key)` equivalence classes.

---

## Major

### M1 — E1 + E7 metadata leaks 0-day targets and hazard domains on Day 0, and pre-sealing runs lack an embargo path

- **Sections:** §11, §15 (E1, E4, E5, E7), §16.2, §20 (O10).
- **Problem:** Four distinct gaps in the disclosure mechanism:
  1. **Day-0 target & domain leakage:** E1 publishes `class`, `author_key`, `timestamp`, and `digest` immediately, and E7 publishes `recipient_organisations` immediately. For a security finding (E4), publishing `class = security`, `recipient_organisations = ["Vendor X"]`, and `author_key` (whose recent public `Run`s show exact target repos/commits!) hands attackers a 30-day head start to find and exploit the vulnerability before a patch exists. For a hazard finding (E5), naming the recipient safety orgs and linking to the author's recent `Run`s leaks the hazard domain and affected model immediately.
  2. **Unsalted digest guessing:** If E1's `digest` (or §16.2's `plaintext_commit`) is a bare SHA-256 hash without a high-entropy random salt sealed alongside the content, low-entropy findings or small mutations of known systems can be brute-forced offline against the public digest.
  3. **Run-to-finding race:** If a researcher discovers a 0-day or severe hazard during a normal platform `Run` (§11), the run's `Outcome`, `Artifact`s, and `RecordedResponse`s enter the platform before E4/E5 sealing occurs — either leaking immediately or sitting in an unmodelled operator-held pre-publication buffer where the operator can suppress them before E1 fires.
  4. **No custodian delivery path for E4/E5 recipients:** E4 and E5 require immediate disclosure to the affected vendor or vetted recipient set, yet §16.3 / O10 only permit custodians to release shares into approved evaluation VMs or publicly at reveal. There is no protocol path for threshold re-encryption/delivery to vetted recipients (and if the operator already saw plaintext on non-TEE runners, E7's recipient list cannot prove the operator didn't also read or privately share it).
- **Scenario:** Researcher Alice runs a fuzzing `ExploratorySession` against `openssl @ commit abc` on Monday. On Tuesday she discovers a critical RCE and files an E4 finding. E1+E7 immediately publish `{class: security, author_key: Alice, recipients: ["OpenSSL"], timestamp: Tue}`. Attackers monitoring the RPL pivot straight to `commit abc` and exploit the bug weeks before the 30-day patch window closes.
- **Proposed fix:**
  1. For E4/E5, **delay `recipient_organisations`, DAG lineage edges, and `author_key` linkage until reveal** (keep E1's existence commitment public via a fresh one-time key + salted commitment `H(content || metadata || salt)` + `class` + `reveal_deadline`), while logging the E7 recipient list inside the sealed bundle so it becomes publicly auditable at `P_disclosure` / `P_hazard_cap` (or commit `H(recipients || salt)` immediately). Explicitly state this tradeoff against E1/E7's current wording.
  2. Mandate high-entropy salted commitments everywhere (`H(plaintext || salt)` with `salt` sealed inside the ciphertext).
  3. Define how confidential/red-team runs seal outputs from the start (e.g., runs flagged as security/hazard research execute inside attested enclaves whose outputs are threshold-sealed directly at completion under E1/E2).
  4. Add an explicit custodian re-encryption/delivery action (logged as a recipient release under E7) for E4/E5, or state clearly that E4/E5 private delivery is out-of-band by the author and that custody only enforces the E2 public-reveal backstop.

---

### M2 — Declaration-splitting, unrevealed dispatched plans, and seed grinding defeat XB (O1), XC, and O3

- **Sections:** §4.1 (XB, XC), §10 (D10, D14), §15 (E3), §20 (O1, O3).
- **Problem:**
  1. **Declaration-splitting defeats O1:** O1 defines `N` as *"the dispatches under its declaration up to the result's leaf."* A contributor who wants best-of-20 selective reporting simply creates 20 separate `Declaration`s with 1 dispatch each and only publishes a `Result` under the lucky one. Each reported `Result` legally displays `N = 1`. Similarly, running 50 `ExploratorySession`s to tune hyperparameters and then 1 `Declaration` → 1 `Dispatch` reports `N = 1`.
  2. **Stale `N` at result leaf:** Counting dispatches only "up to the result's leaf" lets a contributor publish a `Result` after dispatch #1 finishes while dispatches #2–#10 are unlogged/in-flight, permanently stamping `N = 1`.
  3. **Dropped E3 rule allows hiding committed metrics (defeating XC):** `brainstorm.html` (E3) required that *"Preregistered plans stay hidden only until their run's outcome."* `SPEC.md` dropped that sentence and §10 says *"A plan never revealed shows as 'unreported.' Such a plan is not a result, so §15 doesn't apply to it."* Nothing forces a contributor to reveal a `Declaration` even *after* it has a `Dispatch` and `Outcome`!
  4. **Pre-beacon declaration grinding & multi-dispatch seed reuse:** In §10, `seed = H(beacon || decl_id)`. First, a contributor can submit 1,000 `Declaration`s before a beacon, compute all 1,000 seeds locally once the beacon publishes, and dispatch only the luckiest `decl_id` (leaving 999 "unreported"). Second, if a single declaration has multiple dispatches (`N > 1`), `H(beacon || decl_id)` gives every dispatch the exact same seed unless `dispatch_index` is included and `N` is pre-committed.
- **Scenario:** A contributor commits 100 declarations for the same public-benchmark training experiment before beacon round `r`, sees which `decl_id` yields the best data-shuffle seed locally, dispatches only that one, and publishes a confirmatory `Result` with `N = 1` — and never reveals the plan for another experiment where the primary metric failed (hiding outcome switching XC).
- **Proposed fix:**
  1. Restore the E3 rule: any `Declaration` that receives a `Dispatch` MUST have its plan revealed (seal the plan under E2 custody with reveal triggered automatically at `Outcome` or `Dispatch + P_run_timeout`, or reject confirmatory `Result`s whose `Declaration` is unrevealed).
  2. Change O1 to report **both** (a) dispatches under the declaration (total live count, not frozen at result leaf, including failed/overdue dispatches) **and** (b) the author key's total unreported/unrun declarations and exploratory sessions against the same target benchmark/dataset within a rolling window (surfacing declaration-splitting directly in the UI/result metadata).
  3. For multi-run families, commit `planned_n` in `Declaration` and derive per-run seeds as `H(beacon || decl_id || dispatch_index)` for `0 ≤ dispatch_index < planned_n`.

---

### M3 — Covert timing, billing/token, and F-code channels + open-weights RCE bypass XL in attested evaluation

- **Sections:** §16.3, §16.6 (XL), §18.1 (D17), §18.5.
- **Problem:** §16.6 (XL) limits enclave outputs to *"scores and failure-mode codes only; transcripts sealed until reveal; `P_qhold`."* Three unmodelled exfiltration vectors remain:
  1. **Resource/timing covert channels:** Because contributors control the harness (D17), a malicious harness inside the Solve VM can modulate wall-clock runtime, API call count, or exact token count to encode secrets bit-by-bit. Both `Outcome` (`compute_receipt`, `P_budget` telemetry) and the operator's API billing dashboard expose these exact numbers!
  2. **Per-item F-code channel:** Returning per-item F-codes (9 codes ≈ 3.17 bits/item) across a benchmark of `M` items lets a malicious harness deliberately trigger chosen F-codes (e.g., triggering F3 vs F6 vs F7) to exfiltrate `3.17 × M` bits per query. Over `P_qhold` queries, that leaks tens of bits per item — enough to identify the exact mutation in a "mutated classic" (§18.2).
  3. **Untrusted open-weights execution in GPU enclaves:** §16.3 runs open-weights models on NVIDIA CC GPUs. Loading untrusted weights (e.g., PyTorch pickle or `trust_remote_code`) inside the same enclave as grading logic grants arbitrary code execution inside the TEE.
- **Scenario:** A contributor submits a harness to FVBench's held-out split that hashes the hidden mutated rule of each item modulo 8 and intentionally triggers failure code `F1`–`F8` accordingly on query 1, then shifts by 3 bits on query 2, reconstructing the hidden mutations in 5 queries (well within `P_qhold`). Meanwhile, an adversarial operator reads exact per-call prompt/completion token lengths from its API provider bill.
- **Proposed fix:**
  1. Return **only aggregate scores and aggregate F-code histograms** (not per-item F-codes, or pad/coarsen F-codes and runtime/token telemetry to coarse buckets) on held-out splits until reveal.
  2. Pad/quantize enclave wall-clock completion times and disallow publishing fine-grained per-item token/timing metrics for held-out runs until reveal.
  3. Enforce strict safe weight formats (`safetensors` only, zero `trust_remote_code`, pinned inference engine inside the Solve VM) and isolate Solve VM from Grade VM (see B2).

---

### M4 — Kill-VM-after-API-call race breaks exposure completeness (O11) and "clean for P" (O12)

- **Sections:** §16.3 (step 3), §16.5, §20 (O11, O12).
- **Problem:** §16.3 step 3 says *"each [API] call is logged as an exposure."* Because the operator controls the VM lifecycle and the sequencer, an exposure to Model API Provider P happens on the network *before* any post-hoc exposure record reaches the ledger. Additionally, O12 ("no exposure to P before the run in log order") fails under concurrent evaluations on the same held-out item.
- **Scenario:**
  1. *Crash-after-send:* The operator starts an attested VM on a held-out item, lets the attested proxy send the prompt to Provider P (exposing the item to P), and immediately terminates the VM (or drops its exposure log). The exposure ledger has no record of P ever seeing the item; a later evaluation on P is falsely certified "clean for P."
  2. *Concurrent race:* Run 1 (targeting Provider P) and Run 2 (targeting Provider P) are both dispatched concurrently before either finishes. Run 1 exposes the item to P at `t = 10s`, Run 2 queries P at `t = 20s`, and Run 1's exposure record is logged at `t = 30s` (after Run 2's dispatch). Run 2 is falsely labelled "clean for P."
- **Proposed fix:**
  1. **Pre-declare API providers in `Dispatch` and log exposure at `CustodianRelease`.** Custodians embed the `Dispatch`'s exact allowed API provider set into the witnessed `CustodianRelease` record *before* releasing shares, and the enclave proxy restricts egress strictly to that pre-declared set. Killing the VM afterward cannot erase the exposure.
  2. **Strengthen O12 against concurrency:** Define "clean for P" for run `R` as: *no `CustodianRelease` naming provider `P` (other than `R` itself) occurred prior to `R`'s `Outcome` (or prior to `R`'s `CustodianRelease` if runs on the same item+provider are serialized).*

---

### M5 — `P_k_grade` custodian verdict re-checking contradicts D25 and §16.2 secrecy

- **Sections:** §6 (`A-custody`), §9, §16.2, §16.3 (step 5), §20, §22 (D25).
- **Problem:** §16.3 step 5 says *"At least `P_k_grade` custodians may independently re-check deterministic verdicts (G4a),"* and §6 `A-custody` says *"fewer than `P_k_grade` collude on grading."* This is a vestige of pre-v0.4 custodian-run evaluation (`brainstorm.html` line 381) that directly conflicts with settled decision D25 (*"custodian-run evaluation rejected"*) and §16.2 (each custodian holds only a single key share, never plaintext!). A custodian cannot independently re-check a held-out verdict without either reconstructing the plaintext outside a TEE (violating secrecy if `P_k_grade` custodians pool shares, or impossible if `P_k_grade < P_k_cust`!) or running a second attested VM (which requires `P_k_cust` releases and is never specified). Moreover, `CustodianVerdict` (§9) and `P_k_grade` have no formal obligation in §20.
- **Scenario:** A reader sees `P_k_grade = 2` on a benchmark with `P_k_cust = 3`. No protocol exists for 2 custodians to re-check a hidden-test proof without violating 3-of-5 secrecy; conversely, if 3 custodians reconstruct plaintext on bare metal to re-check, a single compromised custodian leaks the benchmark.
- **Proposed fix:** Choose one coherent design:
  - *Option A (consistent with D25):* Drop bare-metal custodian re-checking and `P_k_grade` (or redefine `P_k_grade` as the number of independent **attested grading VMs on distinct cloud/silicon vendors** — e.g., one SEV-SNP on GCP + one TDX on Azure — that must emit matching signed verdicts to mitigate single-vendor TEE/hardware bugs under XO/A-provider), and add a matching obligation in §20.
  - *Option B:* If custodians genuinely re-check post-reveal only (public G4a replication after `P_reveal`), say so explicitly and remove `P_k_grade` from §16.3 and `A-custody`.

---

### M6 — G4a overclaims exactness under sampling, record-only v1 (D5), and SMT nondeterminism (D18), and lacks a dispute/liveness protocol

- **Sections:** §5 (G4a), §6 (`A-checker`), §11 (D5), §12, §18.1 (D18), Appendix A (`P_rep[class]`).
- **Problem:** §5 states G4a's strength as `exact` and its assumptions as only `A-checker`. Four gaps undermine this:
  1. **Sampling ≠ universal exactness:** §12 samples replication targets at rate `P_rep[class]`. Unless `P_rep[G4a] = 1` (unstated!), G4a is *probabilistic* detection (`P_rep[class]`), contradicting §5's `exact` claim and §1's rule that every guarantee states its detection probability.
  2. **v1 has no hermetic replay (D5):** D5 ships v1 in record mode only, with hermetic replay deferred until confirmatory runs exist (D9). For any CPU evaluation outside self-contained proof files, non-hermetic inputs (unpinned dependencies, locale, RNG, CPU vector instruction differences) break exact digest matching on varied hardware.
  3. **SMT nondeterminism in D18 languages:** D18 includes Quint/Apalache and Verus (stretch), both of which rely on Z3. SMT solving is notoriously sensitive to hardware, OS, and timeouts — re-running on varied hardware frequently produces `UNKNOWN`/timeout differences rather than exact bit-for-bit replay unless proof certificates are checked.
  4. **No dispute or replayer-liveness protocol:** §12 never specifies what happens when a beacon-drawn replayer goes offline (how is a backup drawn without operator grinding?), or when a replayer's `Replication` verdict disagrees with the original `Outcome` (how do we distinguish a lying contributor from a griefing replayer?).
- **Scenario:** A contributor submits an Apalache proof that passes on fast hardware just under timeout; a beacon-drawn replayer on slower hardware times out and emits `fails_to_replicate` — or a malicious replayer falsely logs `fails_to_replicate` to grief a rival. The spec provides neither an adjudication path nor a way to tell if `P_rep` even sampled a fabricated non-FVBench CPU eval.
- **Proposed fix:**
  1. Distinguish **exact verification per checked item** (`P_rep = 1` for cheap proof checking like Lean kernels) from **sampled exact verification** (state detection probability `P_rep[class]` right in §5 G4a).
  2. Scope v1 G4a explicitly to hermetic/self-contained proof kernels (Lean kernel, pinned TLC) until hermetic replay ships (D5), and require SMT-based checkers (Apalache/Verus) either to emit checkable proof certificates (e.g., Alethe/Carcara) or to carry a timeout-retry/dispute policy.
  3. Define a deterministic **dispute & fallback protocol**: if a drawn replayer misses a deadline `P_rep_timeout`, deterministically select the next replayer from the beacon-seeded permutation; if `fails_to_replicate` occurs, trigger an automated 3-way tie-breaker across varied hardware and flag/taint the `Result` on confirmed failure.
  4. Update §5 G4a's `Rests on` column to include `A-beacon`, `A-id`, `A-log`, and hermeticity.

---

### M7 — G5 (Compute accounting) and O8 (Compute conservation) are vacuous as stated and ignore shadow accounts and invoice authenticity

- **Sections:** §5 (G5), §6 (`A-billing`), §13, §20 (O8), Appendix A.
- **Problem:**
  1. **O8 is a tautology:** `receipts = attributed + published remainder` holds trivially for *any* `receipts` and *any* `attributed` by defining `remainder := receipts − attributed` — even if 99.9% of compute is unaccounted!
  2. **Missing bound parameter:** G5 claims *"the unaccounted remainder is bounded and published,"* yet neither §13 nor Appendix A defines any maximum bound parameter (e.g., `P_unaccounted_max`).
  3. **Unauthenticated billing & shadow accounts:** §13 does not require provider-signed billing exports (or direct read-only auditor/witness API access to provider billing), so an adversarial operator can alter invoices before publishing the compute certificate. Moreover, `A-billing` ("Provider metering is honest") does not prevent the operator from running secret unlogged workloads on a *separate, unmonitored* cloud account.
- **Scenario:** The operator runs 90% of its audited account's GPU hours on undisclosed private searches, publishes a compute certificate with `remainder = 90%` and explanation `"misc"`, and passes O8 cleanly — or simply opens a second Modal/AWS account on a different corporate card and reports `remainder = 0.1%` on the audited account.
- **Proposed fix:**
  1. Strengthen O8 to require: (a) **disjointness/no double-counting** of receipts across dispatches/sessions, (b) **non-negativity** (`0 ≤ attributed ≤ receipts`), and (c) an explicit threshold flag whenever `remainder / receipts > P_unaccounted_max` (add `P_unaccounted_max` to Appendix A).
  2. Strengthen `A-billing` to specify **provider-authenticated billing records** (signed exports or independent witness/auditor billing-API reads) and state explicitly as a **residual risk** in §21 that G5 covers only declared audited accounts, not off-platform shadow accounts.

---

### M8 — `A-mirror` is undermined by suggesting a Git repository without prohibiting operator admin control

- **Sections:** §5 (G1), §6 (`A-mirror`), §7.3.
- **Problem:** §7.3 suggests publishing checkpoints to *"an independent append-only channel, such as a public Git repository."* A Git repository (e.g., on GitHub) is **not** append-only against its repository owner/admin, who can disable branch protection, force-push, rewrite history, or delete the repo. If the operator owns the mirror repo, `A-mirror` fails under the adversarial-operator threat model. Furthermore, §7.3 does not define what happens if the operator stops pushing to the mirror (liveness) or how witnesses themselves mirror checkpoints.
- **Scenario:** The operator controls the `stationhouse/rpl-checkpoints` GitHub repo, equivocates to a targeted victim, and later force-pushes the mirror history to erase the conflicting checkpoint (relying on victims not having archived prior Git commits).
- **Proposed fix:** Specify that the mirror MUST be operated by an **independent third party** (or multiple independent witness-operated mirrors / an external immutable log such as a public blockchain or Sigstore/CT-style gossip network) to which the operator has append-only or pull-based submission rights and **zero admin/rewrite rights**. Allow witnesses themselves to push cosigned checkpoints to the mirror so the operator cannot block mirroring.

---

### M9 — Ontology extension mechanism (§8.3) does not preserve guarantees, core kinds/edges are missing, and `mutated_from` leaks held-out lineage

- **Sections:** §8.1–§8.3, §14, §16.2, §18.2, §20 (O4, O6).
- **Problem:**
  1. **Extensions can break guarantees (§8.3 / D39):** §8.3 only addresses extension *node* kinds specializing core node kinds. It does not forbid or constrain extension *edge* kinds (a custom edge like `distilled_from` or `filtered_by` could fail to propagate taint/contamination, breaking O4/O6), nor does it prevent an extension kind from defining custom `P_rep`, `P_tol`, or `cap(class)` values that weaken G4a/E2, nor specify who governs the extension registry.
  2. **Missing core node kinds & edges for D38 domains:**
     - *Missing node kinds:* `Code / Tool / Spec / Proof` (for FVBench specs, Lean/Quint proofs, eval harnesses, checkers, and tokenizers — currently awkwardly split between `Pipeline` and `Environment`; retracting a buggy checker or spec needs its own node) and `Trajectory / RecordedResponse` (first-class artifacts for RL rollouts, agent eval transcripts, and mech-interp activation caches).
     - *Missing edges:* `produced_by` / `used_code` (linking `Run` ↔ `Pipeline`/`Code`/`Model`/`Result`), `competes_in` (linking `Result` to `Competition` — using `derived_from` would invert taint semantics!), and `analyzes` / `about` (for mech-interp `Finding`s about a `Model` or `Circuit`, distinguishing "observation about" from "built from").
     - *Unspecified edge direction:* §8.2 never defines whether edges point parent→child (as in `brainstorm.html`'s JS DAG) or child→parent (as the English verbs `derived_from`, `trained_on` read). Ambiguity here causes immediate O4/O6 formalization bugs.
  3. **O6 contamination blind spots:**
     - O6 checks *"no held-out digest among the training inputs' ancestors."* Before reveal, a holdout has a `HoldoutCommit` ciphertext digest; after reveal, individual items have plaintext digests. O6 needs a mapping linking `HoldoutCommit` ↔ revealed bundle ↔ individual item digests, AND must scope contamination to items that were *held-out at the time of evaluation* (since fine-tuning on *retired/public* splits is explicitly intended in §18.2!).
     - Contamination can also travel through `ran_in` (RL training in an `Environment` containing held-out tasks) and `evaluated_on` → `RecordedResponse` → `trained_on` (distilling from held-out eval transcripts).
  4. **Pre-reveal metadata leak on `mutated classics`:** FVBench's held-out split includes *mutated classics* (`mutated_from`). If a `HoldoutCommit` carries a public `derived_from` / `mutated_from` edge pointing to a public classic (e.g., `Raft.tla`), every contributor immediately knows which classic was mutated before reveal!
- **Scenario:** A project registers an RL extension using an edge `rollouts_from` from a held-out `Environment` to a `Dataset`, then trains a `Model` on that `Dataset`; O6 misses the contamination because `rollouts_from` isn't a recognized lineage edge. Separately, a `HoldoutCommit` links `derived_from → Paxos.tla`, telling every FVBench entrant to study Paxos mutations ahead of submission.
- **Proposed fix:**
  1. Require every extension *edge* kind (or forbid extension edges entirely) to declare a core edge kind and strictly inherit its `(taint_propagates, contamination_propagates)` flags; forbid extension kinds from lowering `P_rep`, widening `P_tol`, or extending `cap(class)`; define registry governance.
  2. Add `Code/Spec` (or `Software/Artifact`) and `Trajectory/RecordedResponse` to §8.1 (or explicitly define `Artifact` as the abstract supertype of §8.1 kinds), add `produced_by`, `competes_in`, and `analyzes` edges to §8.2, and fix canonical edge direction (`child → parent` or `parent → child`) explicitly.
  3. Scope O6 to active (unretired) held-out items of the target benchmark, transitively over all lineage edges (`derived_from`, `trained_on`, `ran_in`, `evaluated_on`) and across `HoldoutCommit` ↔ revealed plaintext sub-item digests.
  4. Seal `mutated_from` edges *inside* the held-out ciphertext until reveal.

---

### M10 — FVBench two-sided vacuity witnesses (§18.3) miss temporal/relational properties, witness carveouts, bounded-checker loopholes, and Lean soundness traps; F1–F9 misses the most common failure mode

- **Sections:** §4.1 (XI), §18.1–§18.5.
- **Problem:**
  1. **State-based vacuity fails on temporal & relational properties:** §18.3 defines vacuity witnesses as *states* (`Valid` must reject; model must reach) and frames verification as `Reachable ⊆ Valid`. Yet D19's core domains — consensus protocols, concurrency kernels, and cryptographic schemes — rely heavily on **temporal/liveness properties** (`□(req → ◇resp)`, fairness) and **relational/hyperproperties** (non-equivocation across traces, linearizability, observational equivalence). Single states cannot witness violations of liveness or multi-trace properties.
  2. **Witness-carveout ("lookup-table") gaming:** Any finite set of public vacuity witnesses `(B, R)` can be satisfied vacuously by a synthesized spec `Valid'(s) := (s ∉ B)` and `Model' := R`. In *prove-given-spec*, preventing this requires cryptographic hash-pinning of the reference spec & target theorem (making vacuity witnesses an *item-acceptance* gate, not an adversarial solver gate). In *specify-then-prove*, vacuity witnesses must be **hidden** inside the grading enclave and augmented with **mutation testing**.
  3. **Model-side `Init`-stuffing & dead transitions:** Requiring only that states `r ∈ R` are "reachable" can be trivially satisfied by stuffing `R` into `Init` while leaving protocol transition actions broken or deadlocked.
  4. **Bounded model-checking loopholes (TLC / Apalache):** For TLA+ and Quint, a solver supplying or modifying model-checking configs (`N = 1`, `max_steps = 2`, TLC `CONSTRAINT`s, or random simulation `quint run` instead of exhaustive `quint verify`) can trivially pass a planted-bug item whose bug requires `N = 4` or depth 12, causing false `HOLDS` (F5).
  5. **Lean 4 gaming beyond `sorry` and `native_decide`:** In Lean 4, untrusted submission files can abuse `@[implemented_by]`, `@[extern]`, `@[csimp]`, `Lean.ofReduceBool` / `Lean.trustCompiler`, metaprogramming environment mutation during elaboration, definition/namespace shadowing, or degenerate typeclass instances. Simply running `lean` on the submission file is insufficient.
  6. **Missing failure modes in §18.5 (F1–F9):**
     - **Invalid / non-typechecking proof (compilation/elaboration error):** In single-shot mode (D17) or when a harness emits a broken proof before hitting budget, *none* of F1–F9 applies! This is the single highest-frequency failure mode in prove-given-spec.
     - **Insufficient bound / non-inductive / simulation-only verification** (for TLA+/Quint).
     - **Abstained / `UNKNOWN` / missing trace on `VIOLATED`.**
     - **Verifier/checker timeout or OOM** (also a DoS vector against the grading enclave via exponential kernel reduction like `rfl`/`decide` blowup).
     - **Flaky / nondeterministic SMT verdict** (Apalache/Verus Z3 sensitivity).
     - **Implementation-to-spec refinement mismatch** (for items with `impl/` in §18.4, distinct from prose-to-spec F8).
- **Scenario:** On a TLA+ consensus item with a planted split-brain bug at `N = 4, step = 8`, a solver runs Apalache with `max_steps = 5` and returns `HOLDS`. On a Lean item, a solver uses a local namespace to shadow the target theorem name or invokes `unsafe` meta-code to add an axiom cleanly if the grader doesn't run an independent kernel checker (`lean4checker`) against a pinned reference module.
- **Proposed fix:**
  1. Generalize §18.3 vacuity witnesses to **trace-based (and multi-trace/lasso) witnesses** for temporal and relational properties, and require model-side witnesses to be **valid traces from `Init`** plus **action-coverage / non-deadlock checks** covering every protocol transition.
  2. Specify the grading pipeline explicitly: (a) in *prove-given-spec*, hash-pin `spec/reference.*`, target theorem signatures, and TLC/Apalache bounds/configs in `policy.toml` (requiring inductive invariants where unbounded safety is claimed); (b) in Lean, verify submissions in a clean grading environment using an independent kernel checker (`lean4checker` / exported environment check) asserting definitional equality with the pinned theorem and an explicit axiom whitelist (`propext`, `Classical.choice`, `Quot.sound` only — banning `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, custom axioms, `unsafe`/`extern`); (c) enforce strict grading-checker CPU/memory caps.
  3. Expand §18.5 with at least: `F10` Proof failed to typecheck / verify (unsolved goals or syntax error), `F11` Insufficient bound / non-inductive / simulation-only, `F12` Inconclusive / abstained / malformed verdict, `F13` Checker timeout or OOM, and `F14` Implementation-to-spec mismatch.

---

### M11 — Formal obligations (§20) contain an impossible parameter overload (O9), bounded/scope gaps (O5, O6, O14), and leave multiple guarantees uncovered

- **Sections:** §20 (O1–O15), §5, §7.4, §12, §14, §16.8.
- **Problem:**
  1. **O9 is impossible as stated:** O9 says *"every dispatch has an outcome or is visibly overdue past `P_mmd`."* `P_mmd` is the **log sequencer's Maximum Merge Delay** (§7.1, seconds/minutes), whereas a `Dispatch` can run for hours or days! Using `P_mmd` flags every real training or proof-search run as overdue. O9 also conflates two different drops: *sequencer drop after receipt* (bounded by `P_mmd`) vs. *runner drop after dispatch* (bounded by a missing run-timeout parameter).
  2. **O14 ignores bootstrap threshold upgrades and proactive security:** O14 says *"Re-sharing keeps the secret and the threshold,"* which fails to model the bootstrap threshold upgrade mandated by D28 (e.g., 1-of-1 → 2-of-3 → 3-of-5) and omits the proactive security requirement (combining `< P_k_cust` old-epoch shares with `< P_k_cust` new-epoch shares reveals nothing).
  3. **O5 is bounded-only (Quint) and has a pool-exhaustion liveness bug:** Lineage graphs are unbounded (O4 and O6 are proved in Lean for that reason), so checking O5 only in bounded Quint leaves deep-DAG bugs unproved. Also, on a widely used foundation model/dataset where every replayer has contributed upstream, O5 becomes unsatisfiable unless the lineage exclusion depth/scope or fallback pool is defined.
  4. **Guarantees and rules with NO formal obligation:**
     - `ParamChange` governance, delay `P_param_delay`, hard bounds, and non-retroactivity (§7.4);
     - Witness quorum intersection (`2·P_k_wit − P_n_wit`) + mirror consistency composition (§7.2–§7.3);
     - Outcome switching / metric-match labelling (`XC`, §4.1);
     - Conflict bar (`E6`) and public disclosure decision logging (`E7`, §15);
     - Automatic holdout retirement when exposures exceed `P_exposure_max` (§16.8);
     - Replication liveness and failure propagation (§12);
     - `Retraction.authority` authorization (§14) and `IdentityProvider` `link` equivalence (§17).
- **Proposed fix:**
  1. Split O9 into **O9a** (sequencer merge liveness: every receipted record appears in a mirrored checkpoint by `T_receipt + P_mmd` or produces an attributable sequencer fault) and **O9b** (dispatch liveness: every logged `Dispatch` has an `Outcome` or is flagged overdue past `T_ckpt(dispatch) + P_run_timeout[class]`). Add `P_run_timeout[class]` to Appendix A.
  2. Upgrade O5 to `Quint → Lean`, close over `link` key-rotation equivalence classes, and specify a pool-exhaustion fallback.
  3. Generalize O14 to allow threshold transitions `(k1, n1) → (k2, n2)` and add epoch-isolation secrecy.
  4. Add formal obligations for the uncovered rules listed above (`O16` `ParamChange`, `O17` `XC` metric binding, `O18` `E6`/`E7`, `O19` `P_exposure_max` retirement, `O20` `Retraction.authority`).
  5. **Highest-value vacuity witnesses to require for §20:**
     - *O1:* (a) 1 declaration with 3 dispatches (1 pass, 1 fail, 1 overdue) and a Result claiming `N = 1` must **fail**; `N = 3` must **pass**.
     - *O2:* Duplicate `Outcome` for one `Dispatch`, or `Dispatch` before `Declaration`, must **fail**; valid `Decl → Dispatch → Outcome` must **pass**.
     - *O3:* Operator learns beacon round `r` before `T_ckpt(seal)` and appends `r` in a later leaf must **fail**; `drand_round_time(r) > T_ckpt(seal) + P_clock_skew` must **pass**.
     - *O4:* 3-hop lineage descendant of retracted node must be tainted; node reachable only via `supports`, `cites`, or `supersedes` must **not** be tainted.
     - *O5:* Replayer using a rotated key (`link`) of an ancestor author must **fail**; independent key must **pass**.
     - *O6:* Model trained on a `RecordedResponse` from a held-out eval (or on an extracted sub-item of an active holdout) must **fail**; model fine-tuned on a *retired/public* holdout must **pass**.
     - *O8:* `remainder = 0.9 × receipts` must **fail** the boundedness check (catching the current tautology!); `remainder ≤ P_unaccounted_max × receipts` with disjoint receipts must **pass**.
     - *O10:* Key release to a revoked `EvalImage`, or without a witnessed `CustodianRelease`, or with a replayed attestation quote must **fail**.
     - *O11/O12:* VM killed immediately after `CustodianRelease` naming Provider P must still mark Provider P exposed, causing a subsequent run on P to **fail** `clean(P)`.
     - *O13:* `P_k_cust − 1` shares + ciphertext reveal nothing; `P_k_cust` valid shares + 1 corrupted share still detect/reject corruption and reconstruct `K`.
     - *O15:* `ParamChange` extending `cap(class)` after creation, or operator withholding ciphertext, must not block reveal at `T_ckpt(created) + cap(class)`.

---

### M12 — XF ("Priority theft and front-running") falsely claims zero residual (`—`)

- **Sections:** §4.1 (XF), §5.1, §10 (D10).
- **Problem:** §4.1 lists XF's residual as `—` (none). However, preregistration is optional (D10), and §5.1 explicitly concedes that the adversarial operator can *"refuse a submission before issuing a receipt."*
- **Scenario:** A contributor does not preregister (following D10/D9) and submits a novel `Finding` or `Write-up` to the sequencer. The operator inspects the payload before issuing a receipt, refuses/delays the submission, submits its own competing `Declaration` or `Finding` first, and only later accepts the contributor's submission.
- **Proposed fix:** State XF's real residual honestly in §4.1: *"Pre-receipt front-running by the operator on un-preregistered submissions; mitigated by optional preregistration with salted commitments (`Declaration`), or external timestamping (e.g., OpenTimestamps / public Git) prior to submission."*

---

### M13 — `RecordedResponse` (D12) lacks authenticity against operator forgery, and write-only telemetry (§11) is a covert channel

- **Sections:** §6 (`A-proxy`), §11 (D12), §16.3.
- **Problem:**
  1. Under D12, the platform's logging fetch proxy records external model API responses as `RecordedResponse` artifacts, and replication reuses them. Because the operator runs the proxy and `A-proxy` only assumes network isolation (not operator honesty!), an adversarial operator can fabricate `RecordedResponse` payloads claiming an external judge/model produced favorable outputs when it never did.
  2. §11 allows *"write-only"* telemetry services (e.g., W&B, MLflow) as allowlisted egress. On held-out runs (if telemetry is permitted in eval VMs), "write-only" egress is a direct exfiltration channel for hidden items (XK)!
- **Scenario:** An operator-favored run uses LLM-as-a-judge; the operator injects fabricated 10/10 judge responses into `RecordedResponse`. G4a replication reuses those `RecordedResponse`s and faithfully certifies the fabricated score! Separately, a harness logs a held-out prompt string into a W&B metric tag via allowlisted telemetry egress.
- **Proposed fix:**
  1. State explicitly in §11 and §21 that `RecordedResponse` proves *what bytes entered the sandbox*, NOT that the remote API genuinely produced them (unless backed by provider-signed responses, TLSNotary/DECO, or an attested enclave proxy — and note that optional re-querying by independent replayers detects gross fabrication).
  2. Explicitly forbid all telemetry egress inside held-out attested evaluation VMs (§16.3).

---

### M14 — `Retraction.authority` (§14) is undefined, enabling griefing, censorship-by-taint, or suppression

- **Sections:** §8.2, §14, §15.
- **Problem:** §14 introduces `Retraction { target, reason_class, authority }` with no definition of who is an authorized `authority`, what happens if the operator maliciously issues a retraction, whether retracting an embargoed artifact cancels its E2 automatic reveal, or whether an erroneous/malicious retraction can be disputed or reversed.
- **Scenario:** An adversarial operator (or a compromised moderator) issues a `Retraction` against a rival lab's widely used `Dataset` or `Model`, instantly tainting hundreds of downstream `Result`s and `Write-up`s via O4. Or an author retracts an E4/E5 embargoed finding on Day 29 hoping to cancel Day-30 public disclosure.
- **Proposed fix:**
  1. Define explicit authorization classes for `Retraction.authority` (e.g., `author` self-retraction, `replicated_failure` triggered automatically by adjudicated G4a mismatch, `governance_panel` for external contamination/fraud with public evidence).
  2. Clarify that `Retraction` **never cancels E2 automatic reveal** (the content still reveals at the cap, marked retracted).
  3. Define how contested/erroneous retractions are handled (e.g., epistemic `refutes` edge against the `Retraction`, or a governed `Reinstate` record with clear semantics in O4).

---

## Minor

### m1 — Parameter mismatches: unused, missing, inconsistent, and inline numbers

- **Sections:** §4, §5, §12, §15, §16.8, §20, §21, Appendix A.
- **Problem:**
  1. **Listed in Appendix A but never used in `SPEC.md`:** `P_release_sla` (line 481).
  2. **Used in `SPEC.md` but missing from Appendix A:** `P_k` (§4 line 65).
  3. **Required by spec text / Appendix A descriptions but missing from Appendix A:** `P_run_timeout[class]` (for O9b), `P_unaccounted_max` (for G5/O8), `P_qhold_period` (Appendix A defines `P_qhold` as *"per identity per period"* with no period parameter), `P_clock_skew` and `P_beacon_lag` (for §7.6/O3), `P_reshare_period` (for XN/O14).
  4. **Inconsistent notation:** `P_rep[class]` (§12, Appendix A) vs. `P_rep` (§21 Q4); `P_tol[class]` (§12, Appendix A) vs. `P_tol` (§5 G4b).
  5. **Inline numbers violating the Conventions (line 10):** §16.8 line 315 writes `3-of-5`, `five`, and `1-of-1` inline without referencing `P_k_cust` / `P_n_cust` (and Appendix A `P_bug_frac` gives `0.2–0.3`, fine in Appendix A).
- **Proposed fix:** Reconcile every parameter between body text and Appendix A: either use `P_release_sla` in §16.3 or remove it; add the 6 missing parameters; replace `P_k` with `P_k_wit` / `P_k_cust`; reference `P_k_cust`/`P_n_cust` in §16.8.

---

### m2 — Missing and under-scoped assumptions in §6 Assumptions Register

- **Sections:** §4, §5, §6, §11, §15, §16.
- **Problem:** Several guarantees rely silently on assumptions not listed in §6:
  - `A-witness`: Witness collusion `< 2·P_k_wit − P_n_wit`, witness liveness (`≥ P_k_wit` online), and bounded witness clock skew (for G1, O3, O15).
  - `A-tcb` / `A-eval-image`: The approved `EvalImage` (guest kernel, harness isolation, grading code, proxy binary) is free of exploitable bugs (distinct from `A-tee` hardware isolation and `A-env` egress allowlist).
  - `A-id` independence: `IdentityProvider` does not collude with the adversarial operator (see B8).
  - `A-custody-liveness`: At least `P_k_cust` custodians remain online and resist legal/coercive suppression at reveal time (needed for E2/O15 liveness).
  - `A-sealer-rand`: Author's local sealing client uses cryptographically secure randomness for Shamir polynomials, AEAD keys, and commitment salts (needed for O13 secrecy).
  - **Scope mismatches in existing entries:** `A-checker` lists only Lean, TLC/Apalache, and Quint, whereas G4a (§5) covers general deterministic CPU evals; `A-provider` omits silicon vendors (explicitly paired with compute providers in §4 D33); `A-log`, `A-mirror`, `A-beacon`, and `A-id` omit several dependent sections in the `Used by` column.
- **Proposed fix:** Add the missing assumptions to §6, broaden `A-checker` (or scope G4a in v1 to formal checkers), align `A-provider` with §4 D33, and audit the `Used by` column across all rows.

---

### m3 — Inconsistent labelling of *orchestrator's reading* proposals in body text

- **Sections:** §7.1 (D13), §18.3 (D22, D23), §18.6 (D24), §21 (line 431), §22 (D6, D11–D14, D22–D24).
- **Problem:** §21 lists `D11–D14, D22–D24, D39` as *orchestrator's reading* awaiting CTO confirmation. In the body text, however, D13 (§7.1), D22 (§18.3, grouped inline with CTO decision D21), and D24 (§18.6) omit the *"the orchestrator's reading"* label, making them look decided. Meanwhile **D23** and **D6** appear in §22 but are never cited anywhere in the body text.
- **Proposed fix:** Label D13, D22, D23, and D24 explicitly as *(the orchestrator's reading)* where introduced in the body, cite D23 next to `P_bug_frac` in §18.3, and cite D6 in §16.2.

---

### m4 — Unreferenced record types in §9 and misalignment with §8 node kinds

- **Sections:** §8.1, §9.
- **Problem:** §9 lists `CustodianVerdict`, `CustodianReveal`, and `DisclosureSeal`, none of which appear anywhere else in `SPEC.md`. Conversely, §8.1 defines 9 node kinds (`Dataset`, `Environment`, `Pipeline`, `Model`, `Run`, `Result`, `Finding`, `Write-up`, `Competition`), of which 6 have no record type in §9 (while `Artifact` appears in §9 but not in §8.1).
- **Proposed fix:** Even while §9 remains a `[stub]`, state the mapping cleanly (e.g., `Artifact` carries a `kind` from §8.1's node kinds) and either reference `CustodianVerdict`, `CustodianReveal`, and `DisclosureSeal` in §15/§16 or drop unused names.

---

### m5 — G2 overstates what RPL guarantees about the private external engine

- **Sections:** §2, §5 (G2), §9 (`Decision`), §22 (D1).
- **Problem:** §5 states G2's strength as `deterministic (external)` and says decisions are *"replayable by that engine."* Because the engine stays private (D1) and its records are opaque (`Decision`), external readers cannot replay them.
- **Proposed fix:** Clarify in §5 that the RPL itself provides only **G1 + G6** (tamper-evident ordering and existence of opaque `Decision` digests); deterministic replayability holds only for parties with access to the external engine.

---

### m6 — Statistical leak detection (§16.7) has an adversarial blind spot

- **Sections:** §16.7.
- **Problem:** §16.7 cites *"each submission's public-vs-hidden score gap"* as defence in depth. First, legitimate submissions on mutated/novel items can exhibit large positive or negative gaps (e.g., memorizing public classics vs. generalizing). Second, a cheater who knows the gap is monitored can deliberately cap their hidden-set accuracy to match their public score, or tank their public score, evading gap-based detection.
- **Proposed fix:** Frame public-vs-hidden gap monitoring explicitly as a heuristic audit signal (never an automated disqualification gate) and note its throttling evasion limit.

---

### m7 — Off-log content storage (critical for §17 erasure and scaling) is omitted from `SPEC.md`

- **Sections:** §7, §9, §17.
- **Problem:** `brainstorm.html` (lines 172, 454) establishes a key architectural invariant: *"Content lives off the log; the log carries digests."* `SPEC.md` never states this explicitly, leaving it unclear how §17 erasure, GDPR/copyright takedowns, or terabyte-scale datasets (§19) coexist with an append-only transparency log.
- **Proposed fix:** State explicitly in §7.1 (or §9) that the Merkle log stores only small structured metadata and content digests, while payloads live in content-addressed off-log storage (allowing off-log redaction/takedown without breaking log consistency).

---

## Nits

- **N1 — Silent numbering gaps (`D15`, `Q2`, `Q5`):** §22 jumps from `D14` to `D16` (D15 moved to Q1), and §21 jumps `Q1 → Q3 → Q4 → Q6` (Q2 and Q5 were resolved into §16 and §15). Add one-line tombstones (e.g., `D15 — moved to Q1`, `Q2 — resolved in §16`) so future readers know nothing was accidentally dropped.
- **N2 — Inconsistent listing of universal assumptions in §5:** §6 marks `A-hash, A-sig` as `Used by: all`, yet §5 repeats `A-hash` on G3 and G6 while omitting it on G1 and omitting `A-sig` everywhere. Adopt one convention (e.g., footnote *"All cryptographic guarantees also rest on `A-hash, A-sig`"*).
- **N3 — Mixed terminology in §15 vs. §10:** E1 refers to *"artifact"*, E6 refers to *"finding"*, and §10 says *"plan is not a result, so §15 doesn't apply."* Specify the exact set of §8.1 node kinds subject to E1–E7.
- **N4 — Dual CPU+GPU attestation (§16.3):** Line 276 writes *"AMD SEV-SNP or Intel TDX; NVIDIA confidential-computing GPUs for open weights."* Note that open-weights confidential inference requires **joint CPU-TEE + GPU-CC attestation** (bound together over encrypted PCIe bounce buffers), not GPU attestation alone.
- **N5 — Underspecified O11 text (§20):** Line 407 reads only *"Exposure completeness"*, unlike every other row in §20 which states a concrete predicate (contrast `brainstorm.html` line 437: *"every release or eval event for an item appears in its exposure set"*).
- **N6 — Copyleft/licence propagation on mutated classics (§18.2):** Note that mutated classics derived from copyleft public specs inherit licence obligations once revealed to the public split.

---

## Overall Assessment

`SPEC.md` v0.1 is an unusually clear, well-scoped, and honest first draft. Its foundational architecture — a C2SP transparency log rather than a blockchain, explicit operator can/can't honesty statements (§5.1), an assumptions register (§6), low-friction record-mode onboarding (D5/D9/D11), and attested evaluation on leased confidential VMs (D29/D32) — is strong and avoids the usual over-engineering traps.

**However, the spec is not ready to freeze for Quint/Lean formalization yet.** Three deep architectural tensions run through v0.1 and produce most of the blockers above:

1. **Secrecy vs. availability under an adversarial operator:** D30 (operator holds ciphertext) collides with E2/D34 (operator cannot suppress disclosure), and D27 (operator owns API keys + any API allowed) collides with D25 (operator cannot read held-out items). Both require explicit cryptographic redesign (custodian-replicated/public ciphertext with VSS; two-key Solve/Grade enclave separation and honest tier scoping).
2. **Protocol governance and liveness gaps where the operator still holds the pen:** `EvalImage` approval/revocation, `CustodianRelease` sequencing, `ParamChange` authority, `IdentityProvider` Sybil enforcement, `Retraction.authority`, and unattested timestamps currently let an adversarial operator bypass cryptographic guarantees at the control-plane boundary.
3. **Witness math and formal-obligation precision:** Fixing the witness collusion bound (`< 2·P_k_wit − P_n_wit`), splitting O9 (`P_mmd` vs. `P_run_timeout`), making O8 non-vacuous, resolving the E6/D37 bootstrap conflict, and tightening FVBench's vacuity and Lean/TLA+ grading rules will give the upcoming Quint and Lean models solid, non-vacuous targets.

Once B1–B8 and the core Major items (especially M1, M2, M4, M5, M9, M10, M11) are resolved in v0.2, the design will be in excellent shape to freeze and formalize.

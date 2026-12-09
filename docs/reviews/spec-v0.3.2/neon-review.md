# Review: `SPEC.md` v0.3.2 patch

**Target:** `SPEC.md` v0.3.2 (`review/spec-v0.3.2.diff` against frozen `spec-v0.3.1`), checked alongside `origin/models/log-lift` (`spec/quint/log.qnt`, `lean/ProvenanceLedger/Log.lean`, `lean/AxiomCheck.lean`, `lean/ProvenanceLedger/Witness/Log.lean`) and `crates/rpl-tlog` (`main`).

---

## Executive Assessment of the Time Rules & TSA Phase

Before the itemized findings, direct answers to the soundness questions on D47–D49:

1. **Lower bound `T_late + 1 s + P_clock_skew < round_time(r)`:** **Sound** for the existence-time check under whole-second timestamps whenever fewer than `P_k_wit` witnesses collude (or fewer than `P_k_tsa` authorities are faulty in the TSA phase). At least one attestation `i*` is honest, its clock reading lies in `[ts(i*), ts(i*) + 1 s)`, so `t_exist ≤ t_true(i*) < ts(i*) + 1 s + P_clock_skew ≤ T_late + 1 s + P_clock_skew < round_time(r)`. It is also safe if an RFC 3161 TSA rounds to the nearest second (`±0.5 s < 1 s`). Two caveats:
   - In the **TSA phase**, TSAs do not check log consistency, so this bound **only stops backdating a single newly minted checkpoint** — it does **not** stop an adversarial operator from pre-timestamping many conflicting forks before `round_time(r)` and publishing only the winning fork afterward (**B2**).
   - SPEC's strict `<` with `+ 1 s` is 1 ms (1 s on whole-second values) stricter than `crates/rpl-tlog/src/time.rs`'s `t + 999 ms + margin_ms < deadline`, and §7.2's granularity prose inverts "upper bound" vs "lower bound" (**M3**).
2. **Keeping median `T_ckpt` for the upper bound and other deadlines:** **Right under an honest majority (`2·f < k`)**, because O23 sandwiches `T_ckpt` between honest timestamps, keeps O3's upper bound aligned with O9b/O21's deadlines (`T_ckpt + P_beacon_lag + P_run_timeout[class]`), and avoids letting a single colluder kill liveness (as `T_early` would). **Unsound under `A-tsa` as currently written (`f_tsa < P_k_tsa`, `P_k_tsa ≥ 2`)**, where faulty TSAs control the median (**B1**).
3. **What breaks in the TSA (+ operator-hosted mirror) phase:**
   - `T_ckpt` (G6, O3 upper bound, O9b, O15, O21) breaks under `A-tsa` (**B1**);
   - O3 / G3 / G4a non-grinding breaks against the operator via multi-fork pre-timestamping (**B2**);
   - §16 held-out custody (§16.3, §16.4 steps 3–4, O10) deadlocks or breaks (**B2**);
   - `ParamChange` governance of `P_tsa_list` deadlocks against §7.5 and has no TSA→witness cutover rule (**M2**);
   - Under D49 (operator-hosted mirror), A-mirror does not hold, breaking O26's split-view detection (`log_split`, `log_mirror`) and the relying party's gate (`relyMirrored`) (**M1**).
4. **What the TSA phase cannot provide:**
   - **No witness-side consistency / non-equivocation checking** (`log_equiv` is absent; the sequencer key alone suffices to sign conflicting forks, and TSAs happily timestamp all of them).
   - **No operator-resistant beacon unpredictability (O3)** (multi-fork pre-timestamping before `round_time(r)`, followed by selective publication after `round_time(r)` — even with an independent append-only mirror).
   - **No pinned witness roots for ephemeral verifiers** (breaking §16.4 Solve/Grade VMs and O10).
   - **No witness-operated mirrors or off-sequencer revocation channels** (§16.3).
   - *(Combined with D49's operator-hosted mirror)* **No split-view protection or relying-party mirror gate** (`log_split`, `log_mirror`, `relyMirrored`) against an adversarial operator for first-time readers, ephemeral VMs, or non-gossiping clients.

---

## Blockers

### B1 — `A-tsa` (`f_tsa < P_k_tsa`) and `P_k_tsa ≥ 2` do not protect median `T_ckpt`, breaking G6, O3's upper bound, O9b, O15, and O21 in the TSA phase

- **Sections:** §6 (`A-tsa`, `A-clock`), §7.2 (`Attestations`, `T_ckpt`), §7.5, §20 (O23), Appendix A (`P_k_tsa`).
- **Problem:**
  - `A-tsa` assumes only *"fewer than `P_k_tsa` of the listed timestamp authorities issue a wrong time"* (`f_tsa < P_k_tsa`), and Appendix A allows `P_k_tsa ≥ 2`.
  - While `f_tsa < P_k_tsa` suffices for `T_late` (which only needs one honest attestation), `T_ckpt` is the **median** of the attestation times (§7.2) and is cited by `A-tsa`'s "Used by" column for `G6` and `every deadline during the timestamp-authority phase` (O3 upper bound, O9b, O15, O21).
  - Median accuracy requires a **strict honest majority**: `2·f_tsa < P_k_tsa`. Because the operator selects *which* `P_k_tsa` tokens from `P_tsa_list` to attach to a checkpoint, `f_tsa` (total faulty authorities in `P_tsa_list`) must satisfy `2·f_tsa < P_k_tsa`.
  - **Counterexample:** Under `A-tsa` as written, `P_k_tsa = 2, f_tsa = 1` (or `P_k_tsa = 3, f_tsa = 2`) is permitted. Faulty TSAs can issue timestamps of `0` (dragging `T_ckpt` arbitrarily into the past and forging earlier existence, breaking **G6**) or `2^60` (dragging `T_ckpt` arbitrarily into the future, defeating **O3's upper bound**, **O9b** overdue flagging, **O21** plan reveal, and **O15** bounded disclosure). Even for `f_tsa = 1`, `P_k_tsa = 2` fails `2·f_tsa < P_k_tsa` under every even-median rule (just as `Log.lean`'s `witnessOk_2of3` shows for 2-of-3 witnesses).
  - `A-tsa` also omits liveness (`at least P_k_tsa are live`).
- **Suggested wording:**
  - **§6 (`A-tsa`):**
    > `Before partner witnesses (§7.2): fewer than P_k_tsa / 2 of the authorities in P_tsa_list issue a wrong time (so 2·f_tsa < P_k_tsa for median T_ckpt, O23; T_late holds under the weaker f_tsa < P_k_tsa); at least P_k_tsa are live; honest authorities' clocks are within P_clock_skew of true time and their keys are unforgeable.`
    > Used by: `A-clock, G6, O3 (against contributors only; see §7.2, §21), O9b, O15, O21, every deadline during the timestamp-authority phase`.
  - **§7.2 (`T_ckpt`):**
    > `T_ckpt of a checkpoint is the median of its attestation times. It lies between honest timestamps whenever 2·f_wit < P_k_wit (or 2·f_tsa < P_k_tsa in the timestamp-authority phase) (O23).`
  - **Appendix A (`P_k_tsa`) and §7.5 (Hard bounds):**
    > `TBD, ≥ 3 (**hard bound**, so 2·f_tsa < P_k_tsa tolerates at least one faulty authority for T_ckpt; if 2 is ever used during initial bring-up, f_tsa = 0 for T_ckpt is stated as a residual).`

---

### B2 — The TSA phase breaks O3 (via operator multi-fork pre-timestamping) and deadlocks/breaks §16 held-out custody and O10

- **Sections:** §5 (G1, G3), §5.1, §6 (`A-tsa`), §7.2, §7.6, §16.3, §16.4 (steps 3–4), §20 (O3, O10), §21.
- **Problem:** Two distinct soundness failures are exposed by D48:
  1. **Multi-fork pre-timestamping breaks O3 (and thus G3/G4a sampling) against an adversarial operator — even with an independent mirror:**
     Because RFC 3161 TSAs are stateless and do not check log consistency, at time `t = 0` an adversarial operator can sign 1,000 conflicting checkpoints `cp_1, …, cp_1000` extending the public head `cp_0` (carrying 1,000 alternative `DispatchRequest` or `Outcome` records), obtain `P_k_tsa` valid RFC 3161 tokens at `t = 0` for all 1,000 hashes, withhold them until drand round `r` publishes at `t = 60`, pick the winning branch `cp_k` (luckiest seed or unsampled outcome), and publish only `cp_k` to the mirror. Every check in §7.2, §7.6, and O26 passes without alarm (the mirror sees only `cp_0` then `cp_k`). With even one honest witness, the witness refuses to cosign conflicting forks. Thus in the TSA phase, O3 binds *uncolluding contributors*, not the operator.
  2. **§16 held-out custody and O10 cannot safely operate in the TSA phase:**
     §16.4 step 4 requires the Solve VM to verify `HoldoutCommit` against a checkpoint carrying `P_k_wit` cosignatures from **pinned witness keys**; §16.4 step 3 and O10 require a **witnessed** `Dispatch` and a **witnessed** checkpoint holding `CustodianRelease`; §16.3 publishes `EvalImageRevocation` to **witness mirrors**. None exist in the TSA phase (`P_k_wit = 0`). Substituting TSA tokens (plus an operator-hosted mirror) would let the operator feed a private TSA-stamped fork to ephemeral confidential VMs or split-view custodians, defeating `HoldoutCommit` integrity, `P_qhold_global` (O22a), exposure tracking (O11/O12), and revocation (O25).
- **Suggested wording:**
  - **§7.2 (`Attestations`), replacing the last sentence:**
    > `Timestamp authorities attest time only and do not check consistency. In this phase: (a) G1 non-equivocation rests on clients' checkpoint caches and the mirror (§7.3); (b) O3 prevents contributors from grinding seeds or samples, but an adversarial operator can pre-timestamp multiple forks before round_time(r) and publish only the winning fork afterward (§21); and (c) held-out custody (§16, O10) is unavailable until at least one external witness and an independent mirror are active (§7.4 phase 2).`
  - **§7.6 (add after the second paragraph):**
    > `In the timestamp-authority phase (§7.2), O3 holds against contributors who cannot fork the log, not against an adversarial operator (who can pre-timestamp conflicting forks before round_time(r) and publish one afterward; §21).`
  - **§16.1 (or start of §16.4):**
    > `**Log prerequisite:** held-out custody and attested evaluation require witness bootstrap phase 2 or 3 (§7.4: at least one external witness with pinned key and an independent mirror). They do not run in the timestamp-authority or operator-hosted-mirror phase (D48, D49).`
  - **§21 (expand Timestamp-authority phase bullet):**
    > `- **Timestamp-authority phase** (D48): time rests on P_k_tsa of P_tsa_list public timestamp authorities, not partner witnesses. Timestamp authorities do not check consistency, so (a) equivocation needs only the sequencer's key, (b) an adversarial operator can bypass O3 by pre-timestamping multiple forks before round_time(r) and publishing only the winning fork afterward, and (c) §16 held-out custody does not operate in this phase.`

---

### B3 — O27 (Merkle bridge) is mathematically ill-posed as a Lean obligation, and §6 overstates `A-log`'s proved status while O27 is pending

- **Sections:** §6 (`A-log`), §20 (O27), Appendix E.
- **Problem:** O27 currently reads:
  > *under A-hash (domain-separated, collision-free hashing), a consistency proof accepted by the verifier (C2SP / RFC 9162, as `crates/rpl-tlog` runs it) from tree head `a` to `b` exists iff `a`'s entries are a prefix of `b`'s, and an accepted inclusion proof places exactly that entry at that index.*
  There are four defects that make O27 ill-posed for a Lean proof:
  1. **Undefined "entries" for arbitrary roots / missing algebraic bridge to `Log.lean`:** A tree head `(origin, size, root)` has "entries" only when `root = mth(L)` for a concrete entry list `L` of length `size`. Against a real adversarial sequencer, checkpoints may carry arbitrary 32-byte roots without known preimages. To genuinely bridge `Log.lean`'s ideal-hash `prefixOf` (which relies on `prefixOf_refl`, `prefixOf_trans`, and `prefix_chain` in `Log.lean` lines 126–140), O27 must prove **both**:
     - on concrete entry lists `L_a, L_b`: `∃ p, verify_consistency(p, head(L_a), head(L_b)) ↔ L_a <+: L_b` and `∃ p, verify_inclusion(p, head(L), i, e) ↔ i < |L| ∧ L[i] = e` (including the empty-tree base case `size = 0 ⇒ root = EMPTY_HASH` and `origin` equality); and
     - on arbitrary well-formed tree heads `a, b, c`: `extends(a, b) := ∃ p, verify_consistency(p, a, b)` is reflexive, transitive, and satisfies `prefix_chain` (`extends(a, c) ∧ extends(b, c) → extends(a, b) ∨ extends(b, a)`), and consistent checkpoints bind each leaf index to at most one entry.
  2. **Unsound concrete-hash injectivity trap:** SHA-256 maps arbitrary-length bytes into 256 bits and is not mathematically injective; assuming collision-freedom on concrete SHA-256 in Lean yields `False`. O27 must specify an **abstract hash type** with injective, range-disjoint `leafHash`, `nodeHash`, and `emptyHash` (or equivalently, **explicit collision extraction**).
  3. **Lean vs. Rust trust boundary:** Lean cannot directly verify `crates/rpl-tlog` or Cloudflare Azul's `tlog_core`. O27 should explicitly separate the Lean proof of the C2SP / RFC 6962–9162 verification algorithm from Rust conformance testing (matching how `Log.lean` scopes O26).
  4. **Premature "no longer assumed" claim in §6 (`A-log`):** Until O27 is proved, `A-log` is proved only at the ideal-root model level (O26), not end-to-end to real Merkle proofs.
- **Suggested wording:**
  - **§20 (O27):**
    > `Merkle bridge: for the C2SP / RFC 6962 (RFC 9162 §2.1) consistency and inclusion verification algorithms (as modelled from crates/rpl-tlog, including origin equality and size = 0 ⇒ root = EMPTY_HASH), over an abstract domain-separated injective hash (disjoint leaf, node and empty hashes; equivalently, explicit collision extraction): (1) for tree heads of entry lists L_a, L_b, an accepted consistency proof from head(L_a) to head(L_b) exists iff L_a is a prefix of L_b, and an accepted inclusion proof for (i, e) in head(L) exists iff i < |L| and L[i] = e; (2) for arbitrary well-formed tree heads, proof-existence satisfies Log.lean's prefixOf axioms (reflexivity, transitivity, prefix_chain) and unique entry binding per index. Conformance of crates/rpl-tlog / tlog_core to the verified algorithm is checked by tests.`
  - **§6 (`A-log`):**
    > `The log is append-only and doesn't equivocate. **Proved at the model level (D46):** the log model's invariants hold on every reachable state (O26, spec/quint/log.qnt, lean/ProvenanceLedger/Log.lean), given A-hash, A-sig, A-mirror and A-witness; O27 (pending) bridges the model's ideal root to RFC 6962 proofs, completing the discharge of A-log.`

---

## Majors

### M1 — D49 (operator-hosted mirror) understates the security loss (relying-party gate & split view) and can be confused with `A-storage`

- **Sections:** §5 (G1), §5.1, §6 (`A-mirror`), §7.3, §21, §22 (D49).
- **Problem:**
  - §7.3 and §21 state only that *"a first-time reader of an operator-hosted mirror can't [detect a rewrite]"*. In reality, when the operator administers the mirror (`A-mirror` fails):
    1. **O26's `log_split`, `log_mirror`, and `relyMirrored` (the relying party's gate) do not hold** against the operator, because `Log.lean` assumes a single shared append-only mirror. An operator can serve distinct, internally consistent mirror histories to non-gossiping clients or relying parties, or rewrite the mirror after an ephemeral relying party acts.
    2. **Ephemeral verifiers** (such as §16.4 confidential VMs) are always first-time readers with no persisted mirror pin.
  - Both §7.3 (`A-mirror`) and §11/§15/§16.2/O10 (`A-storage`) use the word "mirror". Without explicit scoping, a reader may assume D49 also permits an operator-hosted ciphertext mirror, breaking D40/O15.
  - Note also that D49 is marked *the orchestrator's reading* and still requires CTO confirmation per Conventions.
- **Suggested wording:**
  - **§7.3 (third bullet):**
    > `**Before independent checkpoint mirrors** (D49, *the orchestrator's reading* of D48's condition that deployment never waits on partner agreements): the **checkpoint mirror** (never the independent ciphertext storage mirror of A-storage / §15 / §16.2) may be an existing public append-only transparency service (which satisfies A-mirror if the operator has no admin/rewrite rights) or an operator-hosted public repository. Under an operator-hosted checkpoint mirror, A-mirror does not hold: a returning client that pinned a head detects a rewrite of what it saw, but first-time readers, ephemeral verifiers, and non-gossiping clients/relying parties cannot detect a rewrite or split view, and O26's split-view and relying-party guarantees (log_split, log_mirror, relyMirrored) do not hold (§21).`
  - **§21 (Operator-hosted mirror bullet):**
    > `- **Operator-hosted checkpoint mirror before partners** (D49): A-mirror does not hold while the operator administers the checkpoint mirror. Returning clients that pinned a head detect a rewrite of what they saw; first-time readers, ephemeral verifiers, and non-gossiping clients or relying parties cannot detect rewrites or split views, so O26's split-view and relying-party gate guarantees do not hold. Applies only to the checkpoint mirror (§7.3), never to A-storage. Closed by independent mirrors.`

---

### M2 — `ParamChange` governance of `P_tsa_list` / `P_k_tsa` conflicts with §7.5 and §21, lacks a hard bound on `P_k_tsa`, and has no downgrade-proof TSA→witness cutover

- **Sections:** §7.2, §7.4, §7.5, §21, Appendix A (`P_tsa_list`, `P_k_tsa`).
- **Problem:**
  1. **Governance contradiction / deadlock:** §7.2 and Appendix A say `P_tsa_list` changes only by `ParamChange` (§7.5). §7.5 requires `P_k_cust` custodian cosignatures for every parameter outside `{P_seal, P_cert, P_budget}`. Before partner agreements exist (D48's deployment condition), there are no custodians to cosign a `ParamChange` — yet §21 simultaneously states *"the operator chooses the list, through `ParamChange`"* (which contradicts §7.5 once custodians exist, and leaves bootstrap governance undefined before they do).
  2. **Missing hard bound:** §7.5 does not list a hard bound on `P_k_tsa`, so an operator-only bootstrap `ParamChange` could lower `P_k_tsa` to `1` or `0`.
  3. **Downgrade attack at phase transition:** Neither §7.2 nor §7.4 defines how verifiers authenticate the transition from the TSA phase (phase 1) to witness phases 2 and 3. Without a pinned cutover (e.g., via `ParamChange` / verifier policy height), an adversarial operator could keep minting forked checkpoints attested only by RFC 3161 TSAs after partner witnesses are onboarded and serve them as "TSA-phase" checkpoints.
- **Suggested wording:**
  - **§7.2 (`Attestations`):**
    > `The initial P_tsa_list and P_k_tsa are pinned in the log's genesis verifier configuration; subsequent changes go through ParamChange (§7.5, requiring P_k_cust custodian cosignatures once custodians exist; before any custodians exist, operator-signed with P_param_delay and stated as a bootstrap residual). Moving from the timestamp-authority phase to witness phase 2 or 3 (§7.4) is recorded by a ParamChange (and pinned by verifiers at its effective checkpoint size); after cutover, TSA-only checkpoints are rejected, preventing downgrade.`
  - **§7.5 (Hard bounds):** Add `P_k_tsa ≥ 3` (matching B1) to the hard-bounds list.
  - **§21 (Timestamp-authority phase bullet):** Replace *"the operator chooses the list, through `ParamChange`"* with *"the operator sets the initial `P_tsa_list` at genesis and, until custodians exist, can change it only with `P_param_delay` seals' notice (once custodians exist, `ParamChange` requires `P_k_cust` custodian cosignatures)."*

---

### M3 — §7.2 Granularity prose is inverted, omits RFC 3161 preimage/granularity and the even-count median rule, and disagrees with `crates/rpl-tlog/src/time.rs` on the 1 ms / 1 s boundary

- **Sections:** §7.2, §7.6, §20 (O3).
- **Problem:** Four concrete specification defects in §7.2:
  1. **Inverted bound wording (line 167):** *"a lower bound on when something existed uses `t + 1 s`"* is backwards. `t + 1 s` (+ `P_clock_skew`) is an **upper bound** on when the record existed ("existed *by* then"), which yields a **lower bound** on `round_time(r)` (`round_time(r) > T_late + 1 s + P_clock_skew`).
  2. **RFC 3161 preimage, distinctness, and granularity unspecified:**
     - §7.2 says *"over the hash of the signed checkpoint note"*, which is ambiguous between the canonical checkpoint text (`origin\nsize\nbase64(root)\n`) and the full signed-note bytes (whose hash changes if signatures are added or reordered) and omits the hash algorithm (SHA-256 per A-hash).
     - §7.2 should state explicitly that each authority in `P_tsa_list` is counted at most once (requiring `P_k_tsa` **distinct** authorities, matching `WitnessPolicy`).
     - RFC 3161 `TSTInfo.genTime` may carry fractional seconds or round-to-nearest (not floor). Specifying that `genTime` is floored to whole seconds and then uses the same `+ 1 s` rounding safely covers both flooring (`[t, t+1)`) and round-to-nearest (`[t-0.5, t+0.5]`, whose upper end is `< t + 1 s`).
  3. **Even-count median rule for `T_ckpt` is undefined:** For even attestation counts (notably 4-of-5!), `T_ckpt` could be the lower middle, upper middle, or floor/ceil average. While all satisfy O23's sandwich property under `2·f < k`, verifiers must agree on one exact integer value or they will disagree on O3's upper bound and deadlines (currently blocking `TODO(O23)` in `crates/rpl-tlog/src/time.rs`).
  4. **1 ms / 1 s boundary mismatch with `crates/rpl-tlog/src/time.rs`:** SPEC §7.6 / O3 require `round_time(r) > T_late + 1 s + P_clock_skew`, whereas `rpl-tlog::time::committed_before` checks `t_ms + 999 + margin_ms < deadline_ms`. On whole-second `round_time(r)` and `P_clock_skew` (e.g., `T_late = 100 s`, `P_clock_skew = 5 s`, `round_time = 106 s`), `rpl-tlog` returns **`true`** (`105999 < 106000`) while SPEC **rejects** (`106 > 106` is false). Pick one rule across SPEC and `rpl-tlog` (strict `>` with `+ 1 s` is cleaner and also covers closed-interval rounding; if keeping `rpl-tlog`'s `+ 999 ms < deadline`, SPEC should write `round_time(r) ≥ T_late + 1 s + P_clock_skew` for C2SP floor timestamps only).
- **Suggested wording:**
  - **§7.2 (`Attestations`, `Granularity`, `T_ckpt`):**
    > - **Attestations.** A checkpoint's time attestations are its witnesses' cosignature timestamps (each witness counted at most once). **Before partner witnesses exist** (the timestamp-authority phase, D48), they are RFC 3161 timestamp tokens over the SHA-256 hash of the canonical checkpoint text (`<origin>\n<size>\n<base64(root)>\n`) — or, if over the full log-signed note, over the exact single-signature note bytes specified by the wire format — from at least `P_k_tsa` **distinct** authorities in `P_tsa_list` (each counted at most once, A-tsa).
    > - **Granularity.** C2SP cosignature timestamps are floored whole seconds, so a timestamp of `t` seconds represents a clock reading in `[t, t + 1)`. RFC 3161 `genTime` values are floored to whole seconds (which, with `+ 1 s`, safely bounds both floored and round-to-nearest authorities). Every check rounds in the safe direction: an **upper bound** on when something existed (and therefore the **lower bound** on a future beacon round `round_time(r)`) uses `t + 1 s`, with strict `<` (`T_late + 1 s + P_clock_skew < round_time(r)`) — and `crates/rpl-tlog` matches this exact bound (`+ 1000 ms`, not `+ 999 ms`).
    > - **`T_ckpt`** of a checkpoint is the median of its sorted attestation times `t_0 ≤ … ≤ t_{m−1}`, using the upper middle element `t_{⌊m/2⌋}` (or lower middle `t_{⌊(m−1)/2⌋}` — pick one deterministically and pin it in O23 and `crates/rpl-tlog`).

---

### M4 — D48's self-run witness fallback is omitted from §7.2, §7.4, §21, and Appendix A

- **Sections:** §7.2, §7.4, §21, Appendix A (`P_k_wit / P_n_wit`), §22 (D48).
- **Problem:** D48 (line 595) explicitly rules: *"a public witness network is tried in parallel; **a self-run witness is only a fallback, stated as a residual**."* Yet §7.2 (line 168), §7.4 (lines 180–185), §21 (line 538), and Appendix A (line 616) only mention the TSA phase and *"one external witness"*, never the self-run witness fallback or its residual risk (an operator-run witness adds no independence against operator equivocation or backdating).
- **Suggested wording:**
  - **§7.4 (Bootstrap):**
    > `Witnesses may come from partners or from an existing public witness network, if it accepts this log. Deployment doesn't wait on either (D48). A self-run witness is only a fallback if neither TSAs nor an external witness are available, and is stated as a residual (§21: it provides no independence from the operator).`
  - **§21 (Residual risks):** Add alongside *"Single-witness time during bootstrap"*:
    > `- **Self-run witness fallback** (D48): if used as a fallback before external witnesses or TSAs, a witness operated by the operator provides no independence against operator equivocation or backdating.`
  - **Appendix A (`P_k_wit / P_n_wit`):**
    > `TBD (the engine uses 4-of-5); bootstrap: 0 in TSA phase (D48), then 1 external (self-run only as residual fallback).`

---

### M5 — Missed updates in §4, §5, §5.1, and §6 (`A-mirror`, `A-witness`, `A-clock`) for D46–D49

- **Sections:** §4, §5 (G1, G3, G6), §5.1, §6 (`A-mirror`, `A-witness`, `A-clock`).
- **Problem:** Several core tables and statements that depend on `A-log`, `A-witness`, `A-mirror`, and `T_ckpt` were not updated by the patch:
  1. **§5 (G1, G3, G6):** Still list `A-log` in "Rests on" as if it were an assumption (contradicting D46), rather than citing theorem O26+O27 over `A-hash, A-sig, A-mirror, A-witness`; G1 and G6 also do not note their bootstrap degradation under D48 (`A-tsa`) and D49 (operator-hosted mirror).
  2. **§5.1 (Operator honesty statement):** Line 110 still says *"(G1, with witness timestamps)"*, and lines 110–111 and 114 state unconditionally that the operator cannot rewrite/backdate, show different readers different histories, or choose seeds/samples after seeing results — which do not hold in the D48/D49 bootstrap phases (see B2, M1).
  3. **§4 (Threat model):** Has no row for public RFC 3161 timestamp authorities (`A-tsa`), and the `Witnesses` row does not note `T_late`'s stronger `f_wit < P_k_wit` tolerance (D47).
  4. **§6 (`A-mirror`, `A-witness`):** Neither row's "Used by" column lists `A-log (O26)`. `A-witness`'s "Used by" also misses `O9b`, `O21`, `O23`, `§16`, and doesn't note that O3's lower bound only needs `f_wit < P_k_wit` or that `A-tsa` replaces it for time in the TSA phase. `A-mirror` doesn't note D49's bootstrap residual.
  5. **§6 (`A-clock`):** Still mentions only `T_ckpt` (not `T_late`), omits the `< 1 s` whole-second truncation slack (an honest clock at `t_true − P_clock_skew` floored to whole seconds can lag `t_true` by up to `P_clock_skew + 1 s`), cites obsolete `O9` instead of `O9b`, omits `O21`, and doesn't note that `A-clock` derives from `A-witness` (O23) or `A-tsa` in the TSA phase.
- **Suggested wording:**
  - **§4 (Threat model):** Add a row for `Timestamp authorities (TSA phase, D48)` modelled as Byzantine up to `f_tsa` with `2·f_tsa < P_k_tsa` for `T_ckpt` (`f_tsa < P_k_tsa` for `T_late`), and note in the `Witnesses` row that `T_late` (O3 lower bound) tolerates `f_wit < P_k_wit`.
  - **§5 (G1, G3, G6):** Replace `A-log` in "Rests on" with `A-log (theorem O26 + O27: A-mirror, A-witness)` (and for G1/G6 note `bootstrap residuals under D48/D49: §7.2–7.4, §21`).
  - **§5.1 (Operator honesty statement):** Add a one-line scope header: *"Once partner witnesses and independent mirrors are active (bootstrap exceptions during the TSA and operator-hosted-mirror phases are stated in §7.2–7.4 and §21):"* and change line 110 to *"witness (or TSA) timestamps"*.
  - **§6 (`A-mirror`):** Used by: `G1, A-log (O26), §16`; note *"relaxed to an operator-hosted checkpoint mirror before partners as a residual (D49, §7.3, §21)."*
  - **§6 (`A-witness`):** Used by: `G1, A-log (O26), A-clock, O3 (lower bound needs only f_wit < P_k_wit), O9b, O10, O15, O21, O23, §16`; note *"absent in the TSA phase (D48; time comes from A-tsa)."*
  - **§6 (`A-clock`):** `Checkpoint time T_ckpt (§7.2) is within P_clock_skew (+ 1 s whole-second truncation) of true time, and T_late + 1 s + P_clock_skew upper-bounds existence time; derived via O23 from A-witness (or A-tsa in the TSA phase).` Used by: `G6, O3, O9b, O15, O21, every deadline`.

---

### M6 — O26 has minor precision discrepancies against `lean/ProvenanceLedger/Log.lean` and over-scopes G1

- **Sections:** §20 (O26).
- **Problem:** Comparing O26 clause-by-clause against `lean/ProvenanceLedger/Log.lean` (on `origin/models/log-lift`, verified with `AxiomCheck.lean` using only `propext` and `Quot.sound`, with full reachability and hypothesis-necessity witnesses in `Witness/Log.lean`):
  - **Exact matches:** `accepted_chain` (prefix chain), `log_rollback` (rollback alarm), `log_split` (two checked clients with inconsistent checkpoints ⇒ alarm), `log_equiv` + `honest_consistent` + `equiv_bound_ok` (`2·P_k_wit − P_n_wit` compromised witnesses), `log_stall` (`> P_n_wit − P_k_wit` withholding witnesses stall non-genesis checkpoints), `noFalseAlarm` (all issued checkpoints consistent ⇒ no alarm).
  - **Two clause precision gaps:**
    1. *"a forked mirror is alarmed"* — `log_mirror` proves that **a client that compared with the mirror after two inconsistent checkpoints were published to it** has alarmed (`0 ≤ cmpLen c`, `i, j < cmpLen c`), not that a fork alarms before comparison (`Witness/Log.lean`'s `mirrorLateSt` witnesses that this hypothesis is necessary).
    2. *"a relying party acts only on a checkpoint mirrored when it acted, on an unforked mirror"* — `relyMirrored` proves `s.relyCp ≠ GENESIS`, `mirrored s s.relyCp` (in state `s`; enforced at the `act` transition by `Enabled .act`), and that the mirror held no two inconsistent checkpoints **at or before `actLen` (when it acted)** — not that the mirror stays unforked forever after.
  - **G1 scope caveat:** Labelling O26 *"Log integrity (G1; A-log as a theorem)"* obscures four aspects of G1 / §7 that `Log.lean` explicitly excludes (documented in `Log.lean` lines 74–76): (a) backdating resistance (requires O23 + timestamps), (b) the `P_seal + P_mmd` overdue-mirroring alarm (assumed, not modelled), (c) dynamic `ParamChange` / witness rotation (§7.5), and (d) real Merkle proofs (deferred to O27).
- **Suggested wording:**
  - **§20 (O26):**
    > `Log integrity (structural core of G1; A-log model theorem, over ideal roots and static parameters, assuming A-mirror and A-sig; excludes timestamps/backdating (O23), overdue-mirroring timing, ParamChange (§7.5), and Merkle proofs (O27)): the client's accepted checkpoints form a prefix chain; a rollback is alarmed; of two checked clients holding inconsistent checkpoints, one alarms; a client comparing with an already-forked mirror alarms; honest witnesses cosign only consistent checkpoints and two inconsistent P_k_wit-cosigned checkpoints need at least 2·P_k_wit − P_n_wit compromised witnesses; more than P_n_wit − P_k_wit withholding witnesses stall non-genesis checkpoints; a consistent sequencer raises no alarm; a relying party acts only on a non-genesis checkpoint mirrored on a mirror that was unforked when it acted.`

---

## Minors

### m1 — O23 and §20.1 (O3 vacuity witness) missed D47/D48 updates

- **Sections:** §20 (O23), §20.1 (O3 row).
- **Problem:**
  - O23 names only `f_wit`, `P_k_wit`, and *"cosignature timestamps"*, omitting the TSA phase `(f_tsa, P_k_tsa)` and the implicit precondition that the checkpoint carries at least `k` distinct attestations.
  - §20.1's O3 vacuity row still reads *"Round time > checkpoint time + skew"* (pre-D47): it omits `T_late`, `+ 1 s`, the upper bound `≤ T_ckpt + P_beacon_lag`, and a must-fail witness in the D47 gap `(T_ckpt + P_clock_skew, T_late + 1 s + P_clock_skew]`.
- **Suggested wording:**
  - **§20 (O23):**
    > `Time accuracy: for a checkpoint carrying at least k distinct attestations (witness cosignatures with k = P_k_wit, or TSA tokens with k = P_k_tsa), if 2·f < k then T_ckpt lies between the minimum and maximum honest attestation times; and if f < k then T_late is no earlier than some honest attestation time.`
  - **§20.1 (O3):**
    > Must fail: `Round public before commitment's T_late + 1 s + P_clock_skew (including the gap T_ckpt + P_clock_skew < round_time(r) ≤ T_late + 1 s + P_clock_skew), or round_time(r) > T_ckpt + P_beacon_lag.`
    > Must pass: `T_late + 1 s + P_clock_skew < round_time(r) ≤ T_ckpt + P_beacon_lag.`

---

### m2 — `RFC 6962` vs `RFC 9162` inconsistency

- **Sections:** §6 (`A-log`), §20 (O27), Appendix E.
- **Problem:** §6 (line 134), Appendix E (line 707), and all doc comments in `crates/rpl-tlog` cite `RFC 6962`, whereas O27 (line 510) cites `RFC 9162`.
- **Suggested wording:** Use consistent citation across §6, O27, and Appendix E (e.g., `RFC 6962 (RFC 9162 §2.1)`).

---

### m3 — §7.2 `T_late` omits `+ P_clock_skew` in true time, and line 170 omits `T_late`

- **Sections:** §7.2 (lines 169–170).
- **Problem:** Line 169 says *"everything in the checkpoint existed by `T_late + 1 s`"* without stating that this is on the honest signer's clock (in true time it is `T_late + 1 s + P_clock_skew`). Line 170 says *"A record's time is the `T_ckpt` of the first checkpoint that includes it"* without mentioning `T_late` (which §7.6 line 198 then defines).
- **Suggested wording:**
  - Line 169: *"…at least one attestation is honest, so everything in the checkpoint existed by `T_late + 1 s` on that honest signer's clock (by `T_late + 1 s + P_clock_skew` in true time)."*
  - Line 170: *"A record's `T_ckpt` and `T_late` are those of the first checkpoint that includes it. **No guarantee reads a time field written by the operator.**"*

---

### m4 — Undefined internal label `"World A"` in §22 (D47)

- **Sections:** §22 (D47, line 594).
- **Problem:** D47 attributes the ruling to `the CTO (2026-12-09), World A`. `"World A"` appears nowhere else in `SPEC.md` and will confuse a v0.3.2 reader.
- **Suggested wording:** Change `the CTO (2026-12-09), World A` to `the CTO (2026-12-09)`.

---

### m5 — Out-of-order obligation numbering in §20

- **Sections:** §20 (lines 508–512).
- **Problem:** The table lists `O23, O26, O27, O24, O25`.
- **Suggested wording:** Place `O26` and `O27` after `O25` so the table remains in numerical order.

---

### m6 — Merge and implementation-coverage notes for v0.3.2 readers

- **Sections:** Header, §6 (`A-log`), §7.1, §20 (O26).
- **Problem:**
  1. The spec states `spec/quint/log.qnt` and `lean/` *"are in this repository"*, which is currently on `models/log-lift` (PR #2) rather than `main` — v0.3.2 should not be tagged until PR #2 merges.
  2. §7.1 names `crates/rpl-tlog` as the verifier, while `rpl-tlog` v0.2.0 on `main` does not yet implement median `T_ckpt`, O3's upper bound (`time.rs` `TODO(O23)`), tile reading (`tiles.rs` `todo!()`), or RFC 3161 TSA verification.
- **Suggested wording:** Merge PR #2 before tagging `spec-v0.3.2`, and in §7.1 note: *"the verifier is `crates/rpl-tlog` (built on Cloudflare Azul's C2SP crates; tile-reading, median `T_ckpt`, and RFC 3161 TSA verification follow in later crate releases)."*

---

## Verdict

**Revise before finalizing/tagging v0.3.2.**

The underlying formal work in PR #2 (`spec/quint/log.qnt` and `lean/ProvenanceLedger/Log.lean`) is solid — all seven invariants are proved unboundedly in Lean using only `propext` and `Quot.sound` with full vacuity witnesses — and the D46–D49 direction is sound. However, the patch cannot land as written while:

1. **B1** leaves `T_ckpt` (G6, O3 upper bound, O9b, O15, O21) unsound in the TSA phase under `A-tsa` (`f_tsa < P_k_tsa`, `P_k_tsa ≥ 2`);
2. **B2** leaves the TSA phase's operator multi-fork pre-timestamping break on O3 unstated and leaves §16 held-out custody / O10 incompatible with the TSA phase;
3. **B3** states O27 in a form that is ill-posed in Lean (abstract hash / collision extraction, arbitrary roots vs. entry lists, Lean vs. Rust conformance) and prematurely marks `A-log` unconditionally discharged while O27 is unproved.

Apply **B1–B3**, **M1–M6**, and **m1–m6**, obtain CTO sign-off on **D49** (still marked *the orchestrator's reading*), and merge PR #2 (`models/log-lift`) before tagging `spec-v0.3.2`. Once those edits are in, no additional review round is needed.

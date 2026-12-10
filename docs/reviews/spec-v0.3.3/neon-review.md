# Review of SPEC v0.3.3

**Target:** `SPEC.md` on branch `spec/v0.3.3` (diff against `origin/main` / `spec-v0.3.2`)
**Scope:** D53 (two-tier batches and seals), D54 (O9a on a seal's earliest attestation time `t_early`), §7.8 (genesis entry vs. `crates/rpl-tlog/src/genesis.rs` and tests), and spec-wide consistency/staleness.

## Verdict

**Do not tag `spec-v0.3.3` yet — fix B1–B2 and M1–M4 first (plus m1–m5).**

D53's two-tier architecture is fundamentally sound for the cryptographic guarantees (G1, G3, G6, and O26 still hold for mirrored seals), **provided** the spec finishes separating "batch checkpoint" from "seal" in every relying-party rule (§7.3, §12.1, §16.4, §16.6, O10, O12, §20.1) and states the unsealed-window / XF boundaries explicitly.

D54's `t_early` inequality is algebraically sound against false accusations up to `f < k`, **but** has two blocking issues in the current text:
1. It mischaracterizes a backdated `t_early` as merely a "liveness cost," hiding that **1** colluding witness or **1** faulty TSA (`f = 1`, which `A-witness` and `A-tsa` both permit!) can permanently suppress attributable O9a censorship detection while seals keep advancing (**B1**).
2. Its fallback ("Before a seal exists, the relying party judges by its own clock") misses the stalled-sealing case once seal 1 exists, and §7.1 omits the submitter's mandatory issuance-time check on `sequenced_at` and `merge_deadline` (**B2**).

§7.8 is close to `crates/rpl-tlog/src/genesis.rs`, but misstates two conditional threshold rules (`2·P_k_wit > P_n_wit` and `P_k_tsa ≥ 3`) as unconditional and omits several security-critical validation rules and normative pointers an independent implementer needs (**M4**).

---

## Executive summary of D53 & D54 soundness

### 1. Soundness of D53 (two-tier batches and seals)

- **Do G1, G3, G6, and O26 still hold?**
  - **Yes, for mirrored seals.** In O26 (`Log.lean`), the sequencer is already adversarial and may sign arbitrary unattested/unmirrored checkpoints; non-equivocation rests on witness quorum intersection (`2·P_k_wit − P_n_wit > f_wit`) over cosigned **seals** and on relying parties acting only on **mirrored seals** (`relyMirrored`). Because a seal is itself a batch checkpoint, consistency between consecutive seals is ordinary RFC 6962 consistency.
  - **No guarantee holds for an unattested batch checkpoint or a receipt before it is covered by a mirrored seal.** Until a seal covering the batch is attested and mirrored, there is no witness non-equivocation, no G6 existence timestamp (`T_ckpt`), and no O3 anchor (`T_late`).
- **Attacks via unattested batch checkpoints:**
  1. **Signing inconsistent batch checkpoints / pre-seal rollback:** Witnesses never see intermediate batch checkpoints, so an adversarial operator can sign conflicting batch checkpoints or roll back an unsealed batch before the next `P_seal` without witness detection. Compliant verifiers never treat batch checkpoints as verified, so G1/G3/G6 are not broken for them; if receipts were issued, dropping or replacing a receipted entry triggers O9a; and if two clients (or one returning client) save conflicting log-signed batch checkpoints (or a batch checkpoint inconsistent with a later mirrored seal), those two log signatures are still self-verifying proof of equivocation under A-sig + O27.
  2. **Faking liveness with batch checkpoints:** An operator that halts sealing/mirroring can keep closing batches and serving fresh batch checkpoints every `P_batch` seconds. Clients and monitors must never treat batch checkpoints as log liveness — only mirrored seals count.
  3. **Front-running (XF) in the `[P_batch, P_seal]` window:**
     - Even **after** issuing a receipt for an unpreregistered submission `A` at `leaf_index = i`, the operator can append its own copy `O` in a later batch (`leaf_index > i`) before the next seal. Both `A` and `O` land in the **same seal** and get the **identical `T_ckpt`** with **zero O9a fault**. Unless priority breaks same-seal ties by `leaf_index` (which `SPEC.md` does not currently specify), the operator ties `A`'s timestamp after issuing a receipt.
     - Worse, if a contributor who **preregistered** `H(X ‖ salt)` reveals or publishes `X` upon getting a receipt or seeing a batch checkpoint — before a mirrored **seal** — the operator can commit its own copy of `X` in the same seal (same `T_ckpt`, zero fault) or drop the unsealed batch and seal its copy first (at the cost of an O9a fault only if the submitter enforces the receipt).
- **Stale one-checkpoint-per-seal assumptions found:** §7.3 (`treats a checkpoint as unverified until it is mirrored`), §12.1 (`outcome's checkpoint`), §16.4 steps 3–4 (`witnessed checkpoint`), §16.6 & O12 (`checkpoint sequence number` / `ckpt_seq`), O10 & §20.1 (`before its record is in a checkpoint`), Appendix A (`P_release_sla`, `P_k_tsa`), plus missing parameter-coupling bounds (`P_seal_max < P_mmd`, `P_beacon_lag`). See **M1–M3**.

### 2. Soundness of D54 (O9a on `t_early`)

- **Algebraic check (no false accusations):**
  For a seal carrying `m ≥ k` distinct attestations (`k = P_k_wit` in witnessed phase, `k = P_k_tsa` in TSA phase), when `f < k`, at least one attestation `t_h` is from an honest attester whose clock read `C_h` at true time `T_h`, with `|C_h − T_h| ≤ P_clock_skew`. For both floored timestamps (`C_h ∈ [t_h, t_h + 1 s)`) and round-to-nearest TSAs (`C_h ∈ [t_h − 0.5 s, t_h + 0.5 s]`), we have `t_early − 1 s ≤ t_h − 1 s < C_h ≤ T_h + P_clock_skew`. Hence `t_early − 1 s > merge_deadline + P_clock_skew` strictly implies `T_h > merge_deadline`: an honest attester truly attested the omitting seal after `merge_deadline`. (Note: because the operator signs `merge_deadline` itself, any clock lag of the sequencer is its own responsibility.)
- **Gap 1 — Censorship suppression at `f = 1` (witnessed and TSA phases):** See **B1**.
- **Gap 2 — Stalled sealing after seal 1 + missing issuance-time check on `merge_deadline`:** See **B2**.

---

## Blockers (B)

### B1. D54's `t_early` allows a single faulty/colluding attester (`f = 1`) to suppress O9a censorship detection under `A-witness` and `A-tsa`

**Where:** §7.1 (line 169), §4 (lines 72–73), §5.1 (line 117), §6 (`A-witness`, `A-clock`, `A-tsa`, lines 141–143), §7.2 (lines 175–178), O9a (line 514), O23 (line 530), §21 (Residual risks).

**Problem:**
1. §7.1 writes: *"colluders can only pull `t_early` earlier (a missed accusation, a liveness cost), never push it later (a false accusation)."* Calling a missed O9a accusation a *"liveness cost"* is wrong: unlike D47 (`T_late` in O3), where a colluder pushing `T_late` later causes valid records to be rejected (a genuine liveness cost), pulling `t_early` earlier **directly lets the adversarial operator censor receipted records without triggering an attributable O9a fault**.
2. `A-witness` explicitly tolerates `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)` (e.g., `f_wit = 1` in 4-of-5) and `A-tsa` explicitly tolerates `2·f_tsa < P_k_tsa` (e.g., `f_tsa = 1` for `P_k_tsa = 3`). Yet with `t_early = min`, **a single colluding witness (`f_wit = 1`) or a single faulty/backdating TSA (`f_tsa = 1`)** can emit timestamp `0` (or `≤ merge_deadline`) on every seal. Neither §7.2 nor `WitnessPolicy::open` rejects a seal with one far-past attestation; the operator chooses which `P_k_tsa` TSA tokens (or which `P_k_wit` witness cosignatures) to attach; and in `crates/rpl-tlog/src/witness.rs`, `earliest_cosign_time()` takes `.min()` over *all* valid witness cosignatures present on the note. Thus **within `A-witness` and `A-tsa`, the operator + 1 colluding attester (or 1 faulty TSA in `P_tsa_list`) can suppress attributable O9a accusations indefinitely** while `T_ckpt`, `T_late`, and all other checks pass!
3. Meanwhile, §5.1 states without qualification that the operator cannot *"drop an outcome after a receipt (O9a)"*, and §4, §6, §7.2, and O23 never define `t_early` or state its asymmetric fault bounds:
   - **No false accusation:** holds under `f_wit < P_k_wit` (or `f_tsa < P_k_tsa`).
   - **Guaranteed attributable O9a detection via `t_early`:** requires **`f = 0` among the seal's counted attestations** (no backdating attester on that seal).

*(Note for the CTO: `T_ckpt` (median) would give both no-false-accusation and no-suppression simultaneously under `2·f < k`, which `A-witness` and `A-tsa` already require. The replacement wording below preserves the CTO's D54 ruling on `t_early` for non-repudiable attribution, states the `f ≥ 1` suppression bound honestly, and adds a `T_ckpt`-vs-`t_early` discrepancy alert so a single backdater cannot hide silently.)*

**Exact replacement wording:**

- **§4 Threat model (lines 72–73):**
  - Witnesses row, Bound column:
    > `` `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`: the first term for non-equivocation, the second for median `T_ckpt` (§7.2); `T_late` (O3 lower bound) and `t_early` (O9a no-false-accusation bound) tolerate `f_wit < P_k_wit`, while attributable O9a detection via `t_early` requires all counted attestations on the seal to be honest (a single backdating witness triggers a `T_ckpt`/`t_early` discrepancy alert, §7.1, §21). Liveness needs at most `P_n_wit − P_k_wit` unavailable (§7.4) ``
  - Timestamp authorities row, Bound column:
    > `` `2·f_tsa < P_k_tsa` for median `T_ckpt`; `f_tsa < P_k_tsa` for `T_late` and O9a no-false-accusation (`t_early`); attributable O9a detection via `t_early` requires no faulty backdating authority among the seal's counted tokens (§7.1, §7.2, §21). Liveness needs at least `P_k_tsa` live. They do not check log consistency ``

- **§5.1 Operator honesty statement (line 117):**
  > `- drop an outcome after a receipt (O9a; attributable via t_early when no counted attester on the seal backdates, and surfaced by a T_ckpt/t_early discrepancy alert whenever 2·f < k; §7.1, §21);`

- **§6 Assumptions register (lines 141–143):**
  - `A-witness`:
    > `` Fewer than `min(2·P_k_wit − P_n_wit, P_k_wit / 2)` witnesses collude (`T_late` and `t_early` no-false-accusation need only `f_wit < P_k_wit`; attributable O9a detection via `t_early` requires `f = 0` among the seal's counted cosigners, §7.1, §21); at least `P_k_wit` are live; honest witnesses' clocks are within `P_clock_skew` of true time. Absent in the timestamp-authority phase (D48; time comes from A-tsa) ``
    (Add `O9a` to `Used by`.)
  - `A-clock`:
    > `` A seal's checkpoint time `T_ckpt` (§7.2) is within `P_clock_skew` (+ 1 s whole-second truncation) of true time, `T_late + 1 s + P_clock_skew` strictly upper-bounds existence time, and `t_early − 1 s − P_clock_skew` strictly lower-bounds at least one honest attester's true time (when `f < k`); derived via O23 from A-witness (or A-tsa in the timestamp-authority phase) ``
    (Add `O9a` to `Used by`.)
  - `A-tsa`:
    > `` Before partner witnesses (§7.2): fewer than `P_k_tsa / 2` of the authorities in `P_tsa_list` issue a wrong time (`2·f_tsa < P_k_tsa` for median `T_ckpt`, O23; `T_late` and `t_early` no-false-accusation hold under `f_tsa < P_k_tsa`, while attributable O9a detection via `t_early` requires no backdating authority among the seal's counted tokens, §7.1, §21); at least `P_k_tsa` are live; honest authorities' clocks are within `P_clock_skew` of true time and their RSA-3072+ or P-384 keys are unforgeable (tokens are logged in the composite-signed log; §7.2, §21, D51) ``
    (Add `O9a` to `Used by`.)

- **§7.1 (line 169) and O9a (line 514):** Combined with **B2** below.

- **§7.2 Time (lines 175–178):**
  - Append to **Granularity** (line 175):
    > `` Symmetrically, a **lower bound** on when an honest attester saw a seal uses `t − 1 s` (strictly below `[t, t + 1)` for floored timestamps and `[t − 0.5, t + 0.5]` for round-to-nearest authorities), giving O9a's accusation threshold `t_early − 1 s > merge_deadline + P_clock_skew` (D54). ``
  - Add a new bullet right after **`T_late`** (after line 177):
    > `` - **`t_early`** of a seal is its earliest attestation time (D54). With fewer than `P_k_wit` colluding witnesses (or fewer than `P_k_tsa` faulty authorities), at least one attestation is honest and no earlier than `t_early`, so that honest attester's clock read strictly above `t_early − 1 s` (true time strictly above `t_early − 1 s − P_clock_skew`). Colluding or faulty attesters can never push `t_early` later (no false O9a accusation), but even one backdating attester on a seal can pull `t_early` earlier and suppress attributable O9a detection on that seal (§7.1, §21). ``

- **O23 (line 530):**
  > `` | O23 | Time accuracy: for a seal carrying `m ≥ k` distinct attestations (witness cosignatures with `k = P_k_wit`, or TSA tokens with `k = P_k_tsa`), if `2·f < k` then `T_ckpt` (the lower middle element `t_{⌊(m−1)/2⌋}` of the sorted attestation times, *the orchestrator's reading*) lies between the minimum and maximum honest attestation times; if `f < k` then `T_late` is no earlier than some honest attestation time and `t_early` is no later than some honest attestation time; and if `f = 0` then `t_early` is an honest attestation time | Lean | ``

- **§21 Residual risks (add bullet after the TSA-phase bullet):**
  > `` - **O9a accusation suppression by a single backdating attester (D54):** judging overdue receipts on `t_early` prevents false accusations up to `f < P_k_wit` (or `f_tsa < P_k_tsa`), but a single colluding witness or faulty TSA (`f = 1`, otherwise tolerated by `A-witness` and `A-tsa`) included in a seal's attestations can backdate its timestamp and suppress attributable O9a faults on that seal. Mitigated by flagging a local discrepancy alert whenever `T_ckpt − 1 s > merge_deadline + P_clock_skew` while `t_early` does not cross the bound, exposing the backdating attester for rotation. ``

---

### B2. D54's "before a seal exists" misses stalled sealing after seal 1, and §7.1 omits mandatory issuance-time receipt validation

**Where:** §7.1 (line 169), O9a (line 514) — and note the corresponding follow-up needed in `crates/rpl-tlog/src/receipt.rs` (`receipt_status`, lines 508–510 and 544–548).

**Problem:**
1. **Stalled sealing after seal 1:** §7.1 says *"Before a seal exists, the relying party judges by its own clock."* Once the log has produced even a single seal `S_0`, a seal exists for the rest of the log's lifetime. If the operator issues a receipt after `S_0` and then **stops sealing or stops updating the mirror** (optionally serving fresh batch checkpoints to fake liveness), the latest mirrored seal remains `S_0` with `t_early(S_0) ≤ merge_deadline`. Under §7.1's literal text — and in `crates/rpl-tlog/src/receipt.rs`, where `receipt_status` checks `match cp.earliest_cosign_time() { Some(t) => ..., None => now > bound }` — the receipt stays `Pending` **forever**, even when `now` is days past `merge_deadline`!
2. **Conflation of local stall alarm vs. third-party-verifiable censorship proof:**
   - A **third-party-verifiable attributable censorship fault** exists when either: (a) a mirrored seal `S` omitting `(leaf_index, entry_hash)` satisfies `t_early(S) − 1 s > merge_deadline + P_clock_skew` (D54), **or** (b) a mirrored seal `S` has `S.size > receipt.leaf_index` and its entry at `receipt.leaf_index` is not `receipt.entry_hash` (by O27's unique entry binding per index, no consistent future seal can ever include the receipted entry at `leaf_index`, proving replacement immediately even before `merge_deadline`).
   - A **local overdue / stall alarm** exists when `now > merge_deadline + P_clock_skew` on the relying party's own clock and **no mirrored seal includes the entry** — whether no seal exists yet **or** the mirror has stalled on a pre-deadline seal (`t_early − 1 s ≤ merge_deadline + P_clock_skew`). This alarms locally (indicating operator/mirror/attester stall), though it is not a self-contained third-party censorship proof until a post-deadline seal appears.
3. **Missing issuance-time term check:** Both `sequenced_at` and `merge_deadline` are operator-signed fields in `rpl-receipt-batch/v1`. Writing `merge_deadline = sequenced_at + P_mmd` without requiring submitters to check `merge_deadline ≤ sequenced_at + P_mmd` and `|sequenced_at − now| ≤ P_clock_skew` on receipt issuance (as `Receipt::check_terms` in `crates/rpl-tlog/src/receipt.rs` does) leaves an obvious loophole: an adversarial sequencer could set `merge_deadline` decades in the future so the receipt never becomes overdue.

**Exact replacement wording (incorporating B1 as well):**

- **§7.1 (replace line 169):**
  > `` - Signed inclusion receipts with maximum merge delay `P_mmd`: a receipt binds the entry's leaf index and leaf hash, the batch's `sequenced_at`, and `merge_deadline` by which the record must appear in a mirrored seal. Submitters must verify at issuance that `merge_deadline ≤ sequenced_at + P_mmd` and `|sequenced_at − now| ≤ P_clock_skew`, rejecting a receipt that fails (treated as refusal before receipt). Censorship or replacement after a receipt is an attributable fault (O9a). **An overdue receipt is judged on a seal's earliest attestation time** (D54): a mirrored seal that doesn't include the record is a third-party-verifiable censorship proof when its earliest attestation `t_early` satisfies `t_early − 1 s > merge_deadline + P_clock_skew` (or immediately, even before `merge_deadline`, if the mirrored seal already has `size > leaf_index` with a different entry at `leaf_index`, since by O27 no consistent extension can restore it). With fewer than `P_k_wit` colluding witnesses (or `P_k_tsa` faulty authorities), at least one attestation is honest and no earlier than `t_early`, so an honest attester saw the omitting seal after `merge_deadline`; colluders can never push `t_early` later (no false accusation), but even one backdating attester on that seal can pull `t_early` earlier and suppress attributable O9a detection (a detection suppression under `f ≥ 1`, §21 — verifiers flag a local discrepancy alert whenever `T_ckpt − 1 s > merge_deadline + P_clock_skew` while `t_early` does not). When no mirrored seal includes the record and either no seal exists yet or the latest mirrored seal has `t_early − 1 s ≤ merge_deadline + P_clock_skew` (stalled sealing or mirroring), the relying party alarms locally once its own clock passes `merge_deadline + P_clock_skew`. ``

- **O9a (replace line 514):**
  > `` | O9a | Log liveness: submitters accept only receipts with `merge_deadline ≤ sequenced_at + P_mmd` and `|sequenced_at − now| ≤ P_clock_skew`; every receipted record is in a mirrored seal by `merge_deadline`, or there's a fault. Third-party-verifiable attribution holds when a mirrored seal omitting the record has `t_early − 1 s > merge_deadline + P_clock_skew` (D54; false-accusation-immune for `f < k`, detection requires no backdating attester on that seal, with a local `T_ckpt`/`t_early` discrepancy alert under `2·f < k`) or has `size > leaf_index` with a different leaf at `leaf_index`; if no post-deadline seal is mirrored (including before any seal exists), relying parties alarm locally once `now > merge_deadline + P_clock_skew` | Quint | ``

*(Implementation note, out of `SPEC.md` scope: update `crates/rpl-tlog/src/receipt.rs` `receipt_status` so callers can distinguish `Overdue` (attributable via `t_early`) from a local stall alarm when `now > merge_deadline + skew_ms` against a pre-deadline seal, rather than returning `Pending` forever when sealing stalls.)*

---

## Majors (M)

### M1. Stale one-checkpoint-per-seal assumptions remain in §7.3, §12.1, §16.4, §16.6, O10, O12, and §20.1

**Where:** §7.3 (line 182), §12.1 (line 296), §16.4 steps 3–4 (lines 364–365), §16.6 (line 381), O10 (line 516), O12 (line 518), §20.1 O10 (line 546).

**Problem:**
Under D53, there are unattested, unmirrored **batch checkpoints** (every `P_batch`) and attested, mirrored **seals** (every `P_seal`). Several security-critical rules still say "checkpoint" where accepting a batch checkpoint would break the guarantee or make the rule undefined:
1. **§16.6 & O12 (`ckpt_seq`):** Batch checkpoints are neither attested nor mirrored, so there is no canonical sequence of batch checkpoints across readers. Counting by "checkpoint sequence number" (`ckpt_seq`) is ambiguous and unverifiable from the mirror. O12 must use the **first mirrored seal** containing each record (`seal_seq`, the ordinal of the first mirrored seal that includes the record — unique even if empty seals occur).
2. **§16.4 steps 3–4, O10, and §20.1 O10:** §20.1 O10 says *"release before its record is in a checkpoint."* Under D53, `CustodianRelease` enters an unattested batch checkpoint within `P_batch` seconds, *before* it is in a witnessed, mirrored seal. Releasing on a batch checkpoint would let the operator drop the unsealed batch and erase the exposure record (breaking O10, O11, and O22a). All four sites must require a **witnessed, mirrored seal** (and §20.1 must explicitly require failing when the record is only in a batch checkpoint).
3. **§7.3 (line 182):** *"treats a checkpoint as unverified until it is mirrored, alarming after `P_seal + P_mmd`."* A non-seal batch checkpoint is **never** mirrored verbatim — it is only *covered* (extended) by the next mirrored seal (matching `ClientState::compare` / `ClientState::gate` in `crates/rpl-tlog/src/client.rs`). Also, §7.3 must make clear that fresh batch checkpoints never reset the mirror-stall alarm.
4. **§12.1 (line 296):** *"A beacon named after the outcome's checkpoint"* — naming a beacon after the outcome's *batch* checkpoint can precede the outcome's *seal* `T_late + 1 s + P_clock_skew`, violating O3. It must say the outcome's **first seal**.

**Exact replacement wording:**

- **§7.3 (replace line 182):**
  > `` - The verifier CLI checks consistency proofs, pins the last mirror head it saw, never treats an unattested batch checkpoint as verified on its own, and treats a served checkpoint as unverified until a mirrored **seal** equal to or extending it is checked against the mirror, alarming if a served checkpoint stays uncovered (or the mirror produces no new seal) past `P_seal + P_mmd`. ``

- **§12.1 (replace line 296):**
  > `` 1. **Sampling.** A beacon named after the outcome's first **seal** chooses targets at rate `P_rep[class]` (O3). `P_rep[proof] = 1`. ``

- **§16.4 steps 3–4 (replace lines 364–365):**
  > `` 3. **Log before release.** Each custodian's service checks: an unrevoked approved measurement, a fresh nonce, a `Dispatch` in a witnessed, mirrored seal within budget, and that its own `CustodianRelease { dispatch_ref, holdout_id, providers, measurement, attestation_digest }` **is included in a witnessed, mirrored seal** (never an unattested batch checkpoint). Only then, and within `P_release_sla`, does it encrypt the **key share matching the image's role** to `pk_e` (O10): problem key for `solve`, grading key for `grade`. The exposure to each declared provider is recorded at this release, so killing the VM afterwards can't erase it (O11). ``
  > `` 4. **Inside the solve VM:** it verifies the `HoldoutCommit` by inclusion proof against a mirrored **seal** signed by the pinned composite log key (§7.1, D51) and carrying `P_k_wit` post-quantum cosignatures (C2SP `subtree/v1` or composite; Ed25519 counts for nothing, §7.4) from **pinned witness keys** (never a host-supplied root or unattested batch checkpoint), decrypts, and runs the harness. Egress goes only to the declared providers, with no telemetry. Open weights: safetensors only, no `trust_remote_code`, a pinned inference engine. ``

- **§16.6 (replace line 381):**
  > `` - **Clean for provider P (O12):** a run R is clean for P if no other run's release naming P for that item first appears in a mirrored **seal** **at or before the first mirrored seal holding R's outcome** (by mirrored seal sequence number `seal_seq`, not time, since median times needn't be monotonic, and never by unmirrored batch checkpoints). Concurrent runs on the same item and provider are therefore never both clean. ``

- **O10 (replace line 516):**
  > `` | O10 | Release by role. `solve`: problem-key share only, for a dispatch in a witnessed, mirrored seal. `grade`: grading-key share only, for a dispatch in a witnessed, mirrored seal, with zero egress and a valid solve attestation. `sealcheck`: shares only for an unaccepted seal whose ciphertext was verified on an independent mirror. `sensitive`: no held-out shares. Every release goes to an unquarantined approved measurement with a fresh nonce, **after** its `CustodianRelease` is in a witnessed, mirrored seal | Quint | ``

- **O12 (replace line 518):**
  > `` | O12 | Clean for P ⇔ no other run's release naming P for that item has `seal_seq ≤ seal_seq(outcome(R))`, where `seal_seq(x)` is the sequence number of the first mirrored seal including `x` | Lean | ``

- **§20.1 O10 (replace line 546):**
  > `` | O10 | Release to a revoked image; release before its record is in a witnessed, mirrored seal (including when it is only in an unattested batch checkpoint); replayed attestation | Fresh, in a witnessed, mirrored seal, approved | ``

---

### M2. D53 unsealed-window boundaries and XF front-running after a receipt are unstated

**Where:** §4.1 (XF, line 89), §5.1 (line 126), §7.1 (line 164), §21 (Residual risks, line 568).

**Problem:**
1. §4.1, §5.1, and §21 all state that the operator can front-run only **"before issuing a receipt"** on unpreregistered submissions. Under D53, a receipt comes back in `P_batch` seconds while the attested **seal** happens up to `P_seal` minutes (or `P_mmd`) later:
   - After issuing a receipt for an unpreregistered submission `A` at `leaf_index = i`, the operator can still append a copied record `O` in a later batch (`leaf_index > i`) before the next seal, giving `O` the **exact same `T_ckpt`** as `A` with zero O9a fault (priority only separates them if same-seal ties are broken by `leaf_index`, which the spec does not state).
   - Even for a **preregistered** commitment `H(X ‖ salt)`, if the submitter reveals or publishes `X` upon receiving a receipt or seeing a batch checkpoint — before a mirrored **seal** — the operator can commit its own copy into the **same seal** (same `T_ckpt`, zero fault) or drop the unsealed batch and seal its copy first (at the cost of an O9a fault).
2. §7.1 and §21 do not explicitly state the security boundary of the unsealed batch window: witnesses do not see batch checkpoints, so an operator can rewrite or sign conflicting unsealed batch checkpoints before `P_seal` without witness detection (caught by O9a if receipted, or as self-verifying equivocation if two conflicting log-signed batch checkpoints — or a batch checkpoint conflicting with a later seal — are collected and compared), and batch checkpoints never demonstrate log liveness.

**Exact replacement wording:**

- **§4.1 XF row (replace line 89):**
  > `` | XF | Priority theft and front-running | Timestamped commitments (ordered by first seal, with `leaf_index` breaking same-seal ties) | **The operator can front-run before issuing a receipt** on unpreregistered submissions, and can still land a copy in the **same seal** (same `T_ckpt`, higher `leaf_index`) during the unsealed window before the next seal. Mitigation: optional preregistration — **revealed only after the commitment is in a mirrored seal**, not merely a receipt or batch checkpoint — or outside timestamping before submission | ``

- **§5.1 (replace line 126):**
  > `` - front-run unpreregistered submissions before issuing a receipt, or land a copy in the same seal before the next `P_seal` tick (XF; preregistered commitments must wait for a mirrored seal before reveal); ``

- **§7.1 Batches bullet (replace line 164):**
  > ``   - **Batches.** The sequencer closes a batch every `P_batch` (seconds). For each batch it signs a checkpoint over the new tree and one receipt batch (below), so a submitter's receipt comes back within seconds. A batch checkpoint carries no attestation; clients don't treat it as verified, no guarantee reads its time, and it never counts toward log liveness. Until a covering seal is attested and mirrored, witnesses cannot prevent the operator from rewriting or forking an unsealed batch checkpoint (though dropping a receipted entry triggers O9a, and any two inconsistent log-signed checkpoints — batch or seal — remain self-verifying proof of equivocation under A-sig and O27). ``

- **§21 Residual risks (replace line 568 and add one bullet):**
  > `` - The operator can front-run unpreregistered submissions before a receipt, and can tie `T_ckpt` within the same seal during the `[P_batch, P_seal]` window (XF; same-seal priority relies on `leaf_index`, and preregistered commitments must wait for a mirrored seal before reveal). ``
  > `` - **Unsealed batch window (D53):** between `P_batch` and the next mirrored seal (`P_seal`), batch checkpoints carry no witness or TSA attestation and provide neither G1 non-equivocation, nor G6 timestamps, nor O3 anchors, nor liveness; any party acting on log state must wait for a mirrored seal. ``

---

### M3. Missing D53 parameter-coupling constraints (`P_seal_max < P_mmd`, `P_release_sla`, `P_beacon_lag`, `0 < P_batch`)

**Where:** §7.5 (line 198), §7.6 (line 203), Appendix A (lines 635–642, 664).

**Problem:**
1. **`P_seal_max < P_mmd`:** An entry batched immediately after a seal waits up to `P_seal` (plus attestation and mirroring latency) for the next seal, yet O9a requires it to be in a mirrored seal within `P_mmd` of `sequenced_at`. Because `P_seal` is operator-only up to `P_seal_max` while `P_mmd` requires custodian cosignatures, `SPEC.md` must constrain `P_seal_max < P_mmd` (with attestation and mirroring headroom); otherwise `P_seal` can legally exceed `P_mmd`, making honest O9a compliance impossible.
2. **`P_release_sla` (Appendix A line 664):** Currently states `(> P_seal + P_mmd)`. Under D53, `P_mmd` starts at `sequenced_at` (at most `P_batch` after submission) and runs to the mirrored seal, so the worst-case log-inclusion latency before a custodian can release is `P_batch + P_mmd` (and `P_batch ≤ P_seal_min ≤ P_seal ≤ P_seal_max`). Anchoring `P_release_sla` to the mutable operator-only `P_seal` without specifying `P_seal_max` or `P_batch + P_mmd` is stale: it should require `> P_batch + P_mmd` (conservatively `> P_seal_max + P_mmd`, plus custodian processing time) so an operator-only `P_seal` increase cannot violate the custodian SLA.
3. **`P_beacon_lag` vs. `P_seal_max` (O3 liveness under D53):** Because O3 checks `round_time(r) ≥ T_late(first seal) + 1 s + P_clock_skew` and `round_time(r) ≤ T_ckpt(first seal) + P_beacon_lag`, a submitter choosing `r` before sealing must clear the worst-case seal delay (`P_seal_max`, or `P_mmd` to resist an adversarial operator delaying sealing up to `merge_deadline`) while remaining within `P_beacon_lag` if sealed immediately. Hence `P_beacon_lag > P_seal_max + 2·P_clock_skew + 1 s` (ideally `> P_mmd + 2·P_clock_skew + 1 s`) is a required liveness bound.
4. **`P_batch` positivity:** `0 < P_batch ≤ P_seal_min`.

**Exact replacement wording:**

- **§7.5 Hard bounds bullet (replace the `P_seal`/`P_batch` clause on line 198):**
  > `` `P_seal_min ≤ P_seal ≤ P_seal_max < P_mmd`, `0 < P_batch ≤ P_seal_min` (so batches are always at least as frequent as seals, `P_mmd` always leaves headroom for sealing and mirroring, and `P_batch` is a latency setting that can't touch a guarantee; D53), ``

- **§7.6 step 1 (append to line 203):**
  > `` Because `T_late(record)` and `T_ckpt(record)` come from the record's first **seal** (not its batch checkpoint), submitters must choose `r` past the next seal, and `P_beacon_lag` must exceed `P_seal_max + 2·P_clock_skew + 1 s` (ideally `P_mmd + 2·P_clock_skew + 1 s`). ``

- **Appendix A (replace lines 636–638, 642, 664):**
  > `` | `P_batch` | Sequencing batch period: how often the sequencer signs a checkpoint and a receipt batch (D53; operator-only, §7.5) | TBD (seconds), `0 < P_batch ≤ P_seal_min` (**hard bound**) | ``
  > `` | `P_seal_min` / `P_seal_max` | **Hard bounds** on `P_seal` (`P_seal_min` also upper-bounds `P_batch`; `P_seal_max < P_mmd` with attestation/mirroring margin) | TBD | ``
  > `` | `P_mmd` | Maximum merge delay, from a receipt's `sequenced_at` to a mirrored seal that includes the record (O9a); `> P_seal_max` | TBD | ``
  > `` | `P_beacon_lag` | Furthest future beacon round a record may name (`> P_seal_max + 2·P_clock_skew + 1 s`, ideally `> P_mmd + 2·P_clock_skew + 1 s`) | TBD | ``
  > `` | `P_release_sla` | Response time for a custodian service's automated release (`> P_batch + P_mmd`, conservatively `> P_seal_max + P_mmd`, plus custodian processing time) | TBD | ``

---

### M4. §7.8 Genesis misstates conditional threshold bounds and omits normative validation rules and pointers needed by an independent implementer

**Where:** §7.8 (lines 216–225).

**Problem (checked against `crates/rpl-tlog/src/genesis.rs`, `composite.rs`, `witness.rs`, `receipt.rs`, `api.rs`, `crates/rpl-sig/src/lib.rs`, and `crates/rpl-tlog/tests/v0_3_0.rs`):**
1. **Inaccurate conditional rules:** §7.8 states *"Validation enforces §7.4's `2·P_k_wit > P_n_wit` and the `P_k_tsa ≥ 3` hard bound, and requires a phase consistent with the lists: the timestamp-authority phase has authorities and no witnesses, and the witnessed phase has `P_k_wit ≥ 1`."*
   In `genesis.rs` (lines 324–368) and `v0_3_0.rs` (lines 238–310):
   - Witness threshold: `P_k_wit ≤ P_n_wit`, and `2·P_k_wit > P_n_wit` **when `P_n_wit > 0`** (so `P_k_wit = 0` iff `P_n_wit = 0`).
   - TSA threshold: `P_k_tsa = 0` **when the authority list is empty (`m = 0`)**, and `3 ≤ P_k_tsa ≤ m` **when `m > 0`**. (In the witnessed phase, an empty TSA list with `P_k_tsa = 0` is valid, and a non-empty TSA list with `3 ≤ P_k_tsa ≤ m` is also permitted — `tests/vectors/genesis-v1.txt` uses the latter!)
   Reading §7.8 literally would reject valid TSA-phase geneses (`2·0 > 0` is false) and valid witnessed-phase geneses with no TSAs (`0 ≥ 3` is false), while failing to require `P_k_wit ≤ P_n_wit` and `P_k_tsa ≤ m`.
2. **Missing security-critical validation rules implemented in `genesis.rs`:**
   - **Size cap:** the encoded genesis must fit in one `tlog-tiles` entry (`≤ 65,535` bytes, `MAX_ENTRY_LEN`).
   - **Origin syntax:** 1–128 bytes of printable ASCII (`0x21..=0x7e`), excluding `+`, and not starting with `/` (needed for `signed-note` key names and unambiguous `LogBinding` context strings).
   - **Log keys:** at least one log key; pairwise distinct public-key bytes (even across algorithm codes) and pairwise distinct 4-byte `signed-note` key IDs (`note_key_id`).
   - **Witnesses:** valid `signed-note` key names (1–255 UTF-8 bytes, no whitespace, no `+`, no control characters), pairwise distinct and distinct from `origin`; **pairwise distinct verifier keys** (prevents one key under two names from filling two quorum slots); exact key length for the algorithm (1312 bytes for ML-DSA-44 `subtree/v1`; the `rpl-sig` public-key length for reserved composite, which decodes in `Genesis` but is rejected by `WitnessPolicy` in v0.3.0).
   - **Timestamp authorities:** 1–255 UTF-8 bytes without control characters, pairwise distinct names, and **pairwise distinct 32-byte certificate SHA-256 hashes** (prevents one authority certificate under two names from filling two `P_k_tsa` slots). Also specify what certificate bytes are hashed (DER-encoded X.509 certificate, once RFC 3161 verification lands).
   - **Order & unattested ban:** list order is preserved and affects the canonical encoding and pin; the unattested phase is forbidden in an RPL genesis (wire values are `1` = timestamp-authority, `2` = witnessed).
   - **Leaf-0 check:** `is_entry_zero_of` requires `cp.size > 0` (an empty tree `size = 0` cannot contain leaf 0) and proof length `≤ 64`; once checked on one checkpoint, consistency proofs preserve leaf 0 on subsequent checkpoints by O27.
3. **Missing normative pointers for an independent implementer:**
   - §7.8 points to `crates/rpl-tlog/src/genesis.rs` and `genesis-v1.txt`, but gives **no** pointer to `crates/rpl-tlog/src/composite.rs` (and `tests/vectors/composite-v1.txt`) for the signature context string (`"stationhouse/rpl/1/" ‖ origin ‖ genesis_pin[32]`), key-ID domain (`"stationhouse/rpl-key/1"`), signed message `M`, `SignatureKind` (1 = checkpoint, 2 = receipt batch), and `0xff` signed-note embedding; **no** pointer to `crates/rpl-sig/src/lib.rs` for algorithm codes `1`–`3`; and **no** pointer to `crates/rpl-tlog/src/receipt.rs` for the `rpl-receipt-batch/v1` wire format.
   - §7.8 should also state explicitly that format-1 genesis does not carry Appendix A numeric parameters (`P_seal`, `P_batch`, `P_mmd`, etc.) or custodian keys.
4. **Wrong decision citation:** Line 217 cites `(D51, D53)`, but genesis pins TSA bootstrap (**D48**) and post-quantum keys (**D51**), not D53 (two-tier batches/seals).

**Exact replacement wording (replace §7.8, lines 216–225):**
> ```markdown
> ### 7.8 Genesis
> Entry 0 of every RPL log is its **genesis**: a canonical binary record (at most 65,535 bytes, one `tlog-tiles` entry) that pins the log's identity, keys and attestation policy (D48, D51). Format 1 holds, in order (list order is significant and enters the pin):
> - the **origin** (`1..=128` bytes of printable ASCII `0x21..=0x7e`, excluding `+`, not starting with `/`), which is the checkpoint origin line and the log key's `signed-note` key name;
> - the **log's composite signing keys** (at least one), each tagged with its `rpl-sig` algorithm code (`1`, `2`, or `3`; `crates/rpl-sig/src/lib.rs`), with pairwise distinct public-key bytes (even across codes) and pairwise distinct 4-byte `signed-note` key IDs;
> - the **witness policy**: `n` witnesses (each with a valid `signed-note` key name of `1..=255` UTF-8 bytes without whitespace, `+`, or control characters, pairwise distinct and distinct from `origin`; algorithm `subtree/v1` ML-DSA-44 with a 1312-byte key, or reserved composite; and pairwise distinct verifier keys) and threshold `P_k_wit` (`0 ≤ P_k_wit ≤ n`, with `2·P_k_wit > n` whenever `n > 0`, so `P_k_wit = 0` iff `n = 0`);
> - the **timestamp-authority policy**: `m` authorities (each with a `1..=255`-byte UTF-8 name without control characters and the SHA-256 hash of its DER-encoded X.509 certificate, both pairwise distinct) and threshold `P_k_tsa` (`P_k_tsa = 0` when `m = 0`; `3 ≤ P_k_tsa ≤ m` when `m > 0`, enforcing §7.5's `P_k_tsa ≥ 3` hard bound);
> - the **bootstrap phase**: `1` = timestamp-authority phase (requires `m > 0` and `n = 0`, hence `P_k_wit = 0` and `3 ≤ P_k_tsa ≤ m`) or `2` = witnessed phase (requires `P_k_wit ≥ 1`; timestamp authorities may be omitted with `m = 0, P_k_tsa = 0`, or listed with `3 ≤ P_k_tsa ≤ m`). An unattested phase is forbidden in an RPL genesis.
>
> The **genesis pin** is entry 0's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ genesis bytes)`. Every log signature binds the pin, origin, key-ID domain (`"stationhouse/rpl-key/1"`), context prefix (`"stationhouse/rpl/1/"`), and signature kind (`1` = checkpoint, `2` = receipt batch) so a signature made under one genesis, kind, or tenant never verifies under another; the normative signature, signed-note embedding, and test vectors are in `crates/rpl-tlog/src/composite.rs` and `crates/rpl-tlog/tests/vectors/composite-v1.txt` (and `rpl-receipt-batch/v1` is in `crates/rpl-tlog/src/receipt.rs`). A verifier is configured from the genesis and checks, through a leaf-0 inclusion proof (length `≤ 64`, requiring `size > 0`, or by consistency from an already-verified non-empty checkpoint), that the genesis is leaf 0 of every seal it accepts. The byte layout is **format 1**, normatively specified in `crates/rpl-tlog/src/genesis.rs` (module documentation, with test vectors in `crates/rpl-tlog/tests/vectors/genesis-v1.txt`). Decoding is strict: one canonical encoding per genesis, exact key lengths, and no trailing bytes. Format 1 does not encode Appendix A numeric parameters or custodian keys; later policy changes come through `ParamChange` records (§7.5), and the genesis itself never changes.
> ```

---

## Minors (m)

### m1. Header and Conventions staleness (version lineage, review history, and seal/rounding conventions)

**Where:** Header (lines 3, 9) and Conventions (line 15).

**Problem:**
1. Line 3 says `(a patch on the frozen v0.3.1, tag spec-v0.3.1)` — stale copy from v0.3.2; v0.3.3 patches `spec-v0.3.2` (which patched `spec-v0.3.1`).
2. Line 9 still says *"Changes from here on come through the formal models' findings, as patch versions"* (v0.3.3 explicitly comes *"from building the sequencer"*) and omits the v0.3.2 review (`docs/reviews/spec-v0.3.2/`) and Appendices E–F.
3. Line 15 (Conventions) still refers to *"checkpoint time `T_ckpt`, a checkpoint's latest attestation time `T_late`"* without saying **seal**, omits `t_early` and lower-bound rounding (`t − 1 s` for O9a, D54), and doesn't note that a receipt's `sequenced_at` only fixes its own `merge_deadline`.

**Exact replacement wording:**
- **Line 3:**
  > `` **Version 0.3.3 (a patch on v0.3.2, tag `spec-v0.3.2`, extending the frozen v0.3.1) · 2026-12-09 · the CTO, with Claude (the orchestrator)** ``
- **Line 9:**
  > `` **Frozen by the CTO on 2026-12-05.** Changes from here on come through formal-model and implementation findings, as patch versions. v0.1 had a cross-model review (Neon, `docs/reviews/gemini-spec-v0.1.md`), v0.2 and v0.3 had confirmation rounds (`docs/reviews/gemini-spec-v0.2-confirm.md`, `docs/reviews/gemini-spec-v0.3-confirm.md`), and v0.3.2 had a review and confirmation round (`docs/reviews/spec-v0.3.2/`). Appendices B–F map each round's changes. It comes from the design brainstorm in `docs/brainstorm.html`, which keeps the decision history and diagrams. Where the two disagree, this document wins. ``
- **Line 15:**
  > `` - **Time** always means a **seal's** checkpoint time `T_ckpt`, latest attestation time `T_late`, earliest attestation time `t_early` (all §7.2), or drand round time — never a time an operator wrote into a record (a receipt's `sequenced_at` only fixes its own `merge_deadline`). Whole-second timestamps round in the safe direction: an upper bound on existence time uses `t + 1 s` (so O3's lower bound is `round_time(r) ≥ T_late + 1 s + P_clock_skew`, *the orchestrator's reading*, matching `crates/rpl-tlog`), and a lower bound on seal attestation time uses `t − 1 s` (so O9a's accusation bound is `t_early − 1 s > merge_deadline + P_clock_skew`, D54). ``

---

### m2. Appendix F accuracy and completeness

**Where:** Appendix F (lines 762–770).

**Problem:**
1. Row 1 (`Where`) omits `§22` (and once M1–M3 land, Conventions, §7.3, §12.1, §16.4, §16.6, O10, O12, §20.1, §21).
2. Row 3 (`Where`) omits `§22` (and once B1–B2 land, Conventions, §4, §5.1, §6, §7.2, O23, §21).
3. Row 4 (`Where`) omits `Header`, and `Decision` says `D51, D53` instead of **`D48, D51`** (genesis is unrelated to D53).
4. Row 5 (`Decision`) cites only `D46`, but the v0.3.0 crate update also reflects `D51` (composite + `subtree/v1` + per-batch receipts) and `D48` (genesis).

**Exact replacement wording (replace Appendix F table, lines 764–770):**
> ```markdown
> | Change | Where | Decision |
> |---|---|---|
> | Two tiers: batches every `P_batch` (log-signed checkpoint and receipt batch) and seals every `P_seal` (attested and mirrored); only seals count for `T_ckpt`, `T_late`, `P_mmd`, O10, O12 and verification; unsealed-window and XF boundaries stated | Header, Conventions, §4.1, §5, §5.1, §7.1–§7.3, §7.6, §12.1, §16.4, §16.6, O10, O12, §20.1, §21, §22, Appendix A | D53 |
> | `P_batch` added to the operator-only allowlist, with hard bounds `0 < P_batch ≤ P_seal_min` and `P_seal_max < P_mmd`; `P_beacon_lag` and `P_release_sla` bounds aligned | §7.5, §7.6, Appendix A | D53 |
> | O9a judged on a seal's earliest attestation time `t_early`, with receipt issuance-time term checks, stalled-seal local alarm, and `f ≥ 1` suppression residual + `T_ckpt`/`t_early` discrepancy alert | Header, Conventions, §4, §5.1, §6, §7.1, §7.2, O9a, O23, §21, §22 | D54 |
> | The genesis entry specified (contents, pin, validation, normative byte layout in `crates/rpl-tlog` and pointers to `composite.rs`, `receipt.rs`, `rpl-sig`) | Header, §7.8 | D48, D51 |
> | `crates/rpl-tlog` implementation-coverage note updated for v0.3.0 | §7.1 | D46, D48, D51 |
> ```

---

### m3. Appendix A allowlist & terminology consistency

**Where:** Appendix A (`P_seal` line 635, `P_clock_skew` line 639, `P_k_tsa` line 641, `P_cert` line 654, `P_budget` line 670).

**Problem:**
1. Only `P_batch` is labelled `(operator-only, §7.5)` in Appendix A, while the other three §7.5 allowlist parameters (`P_seal`, `P_cert`, `P_budget`) are not — making the allowlist look inconsistent at a glance.
2. `P_k_tsa` still says *"Timestamp tokens a checkpoint needs"* rather than *"a seal needs"*.
3. `P_clock_skew` lists only witnesses and TSAs, though submitters also use it to validate receipt `sequenced_at` and O9a's `t_early` bound.

**Exact replacement wording:**
- Line 635 (`P_seal`):
  > `` | `P_seal` | Seal period: how often a batch checkpoint is attested and mirrored as a seal (D53; operator-only, §7.5) | TBD (minutes), within `[P_seal_min, P_seal_max]` | ``
- Line 639 (`P_clock_skew`):
  > `` | `P_clock_skew` | Allowed clock skew of witnesses, timestamp authorities, and receipt term / O9a checks | TBD (seconds) | ``
- Line 641 (`P_k_tsa`):
  > `` | `P_k_tsa` | Timestamp tokens a seal needs in the timestamp-authority phase | TBD, ≥ 3 (**hard bound**; pinned at genesis; so `2·f_tsa < P_k_tsa` tolerates at least one faulty authority for `T_ckpt`) | ``
- Line 654 (`P_cert`):
  > `` | `P_cert` | Seals per compute certificate (operator-only, §7.5) | TBD, ≤ `P_cert_max` | ``
- Line 670 (`P_budget`):
  > `` | `P_budget` | FVBench budget tiers (operator-only, §7.5) | TBD | ``

---

### m4. Minor "checkpoint" → "seal" terminology cleanup in §5 (G6) and §7.2

**Where:** §5 G6 (line 108), §7.2 (lines 174, 176, 177).

**Problem:**
These four places still say "checkpoint" where D53 means "seal" (batch checkpoints carry no attestations and have no `T_ckpt` or `T_late`).

**Exact replacement wording:**
- **§5 G6 (line 108):**
  > `Committed material provably existed, unchanged, at its first seal's time T_ckpt`
- **§7.2 Attestations (line 174):**
  - Replace `A checkpoint's time attestations` with `A seal's time attestations`.
  - Replace `at its effective checkpoint size); after cutover, TSA-only checkpoints are rejected` with `at its effective seal size); after cutover, TSA-only seals are rejected`.
- **§7.2 `T_ckpt` (line 176):**
  - Replace `**T_ckpt** of a checkpoint` with `**T_ckpt** of a seal`.
- **§7.2 `T_late` (line 177):**
  - Replace `**T_late** of a checkpoint` with `**T_late** of a seal`.

---

### m5. §7.1 implementation-coverage note omits two remaining v0.3.0 deferrals listed in `crates/rpl-tlog/src/lib.rs`

**Where:** §7.1 (line 170).

**Problem:**
`crates/rpl-tlog/src/lib.rs` (lines 38–40) notes four items deferred past v0.3.0: RFC 3161 TSA verification, median `T_ckpt`, reserved composite witness cosignatures, and post-genesis `ParamChange` (plus the sequencer). §7.1 line 170 omits reserved composite witness cosignatures and post-genesis `ParamChange`.

**Exact replacement wording (parenthetical in §7.1 line 170):**
> `(tile reading, post-quantum composite and subtree/v1 verification, the genesis entry and per-batch receipts are implemented (v0.3.0); median T_ckpt, RFC 3161 TSA verification, reserved composite witness cosignatures, post-genesis ParamChange, and the sequencer follow)`

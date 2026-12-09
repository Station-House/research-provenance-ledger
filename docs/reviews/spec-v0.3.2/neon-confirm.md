# Confirmation: `SPEC.md` v0.3.2 (post-fix round + D49, D50, O27, D51, D52)

**Target:** `SPEC.md` on `confirm2` / `origin/spec/v0.3.2` (`4866ecd`, diffed against `origin/main`), checked against `docs/reviews/spec-v0.3.2/neon-review.md`, `lean/ProvenanceLedger/Merkle.lean`, `lean/AxiomCheck.lean`, `lean/README.md`, and `crates/rpl-tlog`.

---

## 1. Review Findings Checklist (B1–B3, M1–M6, m1–m6)

All 15 findings from `docs/reviews/spec-v0.3.2/neon-review.md` are resolved:

| Finding | Status | Where verified in `SPEC.md` |
|---|---|---|
| **B1** (`A-tsa` honest majority + `P_k_tsa ≥ 3` hard bound + liveness) | Resolved | §4 (L71), §6 `A-tsa` (L141), §7.2 (L172), §7.5 (L194), App. A (L624) |
| **B2** (TSA-phase operator multi-fork O3 residual + §16 log prerequisite) | Resolved | §5 G3 (L102), §5.1 (L110), §6 `A-tsa` (L141), §7.2 (L170), §7.6 (L204), §16.1 (L332), O3 (L494), §21 (L550) |
| **B3** (O27 Lean statement + `A-log` scope) | Resolved & superseded by PR #3 | Header (L5), §6 `A-log` (L137), O27 (L520) — **stale in App. E (see Cm3)** |
| **M1** (D49 security loss + `A-storage` separation + CTO confirmation) | Resolved | §6 `A-mirror` (L138), §7.3 (L179), §21 (L551), §22 D49 (L606) |
| **M2** (`P_tsa_list`/`P_k_tsa` genesis pin, pre-custodian `ParamChange`, cutover) | Resolved | §7.2 (L170), §7.4 (L189), §7.5 (L193–L194), O16 (L508), §21 (L550), App. A (L623–L624) |
| **M3** (§7.2 granularity prose, TSA preimage/distinctness/`genTime`, `T_ckpt` tie-break, `≥` boundary) | Resolved | Conventions (L13), §7.2 (L170–L172), §7.6 (L199), O3 (L494), O23 (L516), §20.1 (L527). *(Math check: on integer milliseconds, `crates/rpl-tlog`'s `t + 999 ms + margin < deadline` is identically equivalent to `deadline ≥ t + 1 s + margin`, and holds strictly for both floored `[t, t+1)` and round-to-nearest `[t-0.5, t+0.5]` clocks.)* |
| **M4** (D48 self-run witness fallback) | Resolved | §7.4 (L189), §21 (L549), App. A (L629) |
| **M5** (§4, §5, §5.1, §6 `A-mirror`/`A-witness`/`A-clock`) | Resolved | §4 (L70–L71), §5 (L100, L102, L106), §5.1 (L110, L113), §6 (L138–L140) |
| **M6** (O26 precision vs `Log.lean` + G1 exclusions) | Resolved | O26 (L519) |
| **m1** (O23 TSA/distinctness + §20.1 O3 vacuity witnesses) | Resolved | O23 (L516), §20.1 (L527) |
| **m2** (`RFC 6962 (RFC 9162 §2.1)` unified) | Resolved | Header (L5), §6 (L137), O27 (L520), App. E (L720, L735) |
| **m3** (`T_late` true-time bound + record-level `T_late`) | Resolved | §7.2 (L173–L174) |
| **m4** (`World A` removed from D47) | Resolved | §22 D47 (L604) |
| **m5** (§20 table numeric order) | Resolved | §20 (L516–L520: `O23–O27`) |
| **m6** (`crates/rpl-tlog` coverage note + PR #2/#3 merged) | Resolved, then **staled by D51/O27 (see Cm2)** | §7.1 (L166) |

---

## 2. Verification of New Rulings & Proved Obligations (D49, D50, O27, D51, D52)

- **D49 (CTO confirmed):** Confirmed consistently in §7.3 (L179), §22 (L606), and Appendix E (L742). Minor cross-reference tension with D50 on public transparency services in §7.3 (see **Cm6**).
- **D50 (CTO accepts TSA-phase operator-grinding residual):** Written consistently in §5.1 (L110), §7.2 (L170), §7.6 (L204), §21 (L550), and §22 (L607). Appendix E L725 needs `§22` and `D50` in its `Where` / `Decision` columns (see **Cm3**).
- **O27 proved (PR #3, `lean/ProvenanceLedger/Merkle.lean`):** Header (L5), §6 `A-log` (L137), and §20 O27 (L520) accurately match `Merkle.lean`, `AxiomCheck.lean` (`propext` and `Quot.sound` only), `lean/README.md`, and `crates/rpl-tlog/tests/merkle_vectors.rs`, including availability out of scope and the tightened hash hypothesis (injective leaf/node hashing; domain separation only for `mth_inj`). However, **§7.1 (L166)** omits O27 (**Cm2**) and **Appendix E (L719, L727)** still states O27 is incomplete / `A-log` is proved only at the model level (**Cm3**).
- **D51 (post-quantum signatures):** Wired into Header (L5), §6 `A-hash, A-sig` (L143), §7.1 (L162), §7.4 (L182), §21 (L548, Q7 tombstoned L568), §22 (L608), and Appendix E (L740), **but incomplete/contradictory in four places**:
  1. **§7.2 (L169–L171)** still says witnesses cosign with `C2SP cosignature/v1` (Ed25519!) and does not exclude Ed25519 cosignatures from time attestations (**CB1**);
  2. **§7.2 (L170)** omits D51's normative requirement that every TSA token is logged in the composite-signed log (**CB2**);
  3. **§16.1 (L332) and §16.4 step 4 (L351)** do not specify that pinned witness keys (and the pinned log key) are post-quantum per D51 (**Cm1**);
  4. **§7.1 (L166)** `crates/rpl-tlog` coverage note, **§6 (`A-hash, A-sig`, `A-tsa`)**, **Appendix A (`P_tsa_list`)**, and **Appendix E (L740)** need alignment (**Cm2, Cm3, Cm4**).
- **D52 (drand BLS12-381 residual):** Written consistently in Header (L5), §6 `A-beacon` (L142), §21 (L547), §22 (L609), and Appendix E (L741). Missing a cross-reference in **§7.6 (`Randomness`)** (**Cm5**) and `Header, §7.6, §22` in Appendix E L741 (**Cm3**).
- **Stale / `pending` / Markdown check:** Zero remaining `pending` markers; zero broken Markdown table rows. Only two technical conventions remain marked `*the orchestrator's reading*` (see §5 below).

---

## 3. Blockers

### CB1 — §7.2 contradicts §7.4 and D51 by specifying C2SP `cosignature/v1` (Ed25519) for witness timestamps and does not exclude Ed25519 from `T_ckpt` / `T_late`

- **Locations:** `SPEC.md` §7.2 (L169–L171) vs. §6 `A-hash, A-sig` (L143), §7.4 (L182), §22 D51 (L608).
- **Problem:** §7.4 (L182) states: *"A cosignature counts toward `P_k_wit` only if it is post-quantum: C2SP `subtree/v1` (ML-DSA-44) or the log's composite (D51). Ed25519 `cosignature/v1` cosignatures count for nothing."* Yet §7.2 (L169) still reads *"Witnesses cosign with C2SP `cosignature/v1` timestamps..."*, and §7.2 `Attestations` (L170) reads *"A checkpoint's time attestations are its witnesses' cosignature timestamps"* without excluding Ed25519 `cosignature/v1`. If a verifier ignored Ed25519 for `P_k_wit` but still ingested its timestamp into `T_ckpt` or `T_late`, a forged Ed25519 cosignature could poison checkpoint time. §7.2 `Granularity` (L171) also says *"C2SP cosignature timestamps"* without naming `subtree/v1` and composite timestamps.
- **Exact wording:**
  - **§7.2 (L169):**
    > `- Witnesses cosign with post-quantum cosignatures carrying whole-second timestamps — C2SP subtree/v1 (ML-DSA-44) or the log's composite (D51; Ed25519 cosignature/v1 counts for nothing) — and refuse checkpoints whose claimed time is outside P_clock_skew of their own clock.`
  - **§7.2 (`Attestations`, L170, first sentence):**
    > `- **Attestations.** A checkpoint's time attestations are its witnesses' post-quantum cosignature timestamps — C2SP subtree/v1 (ML-DSA-44) or the log's composite (each witness counted at most once; Ed25519 cosignature/v1 cosignatures are ignored and count neither toward P_k_wit nor toward T_ckpt or T_late, D51).`
  - **§7.2 (`Granularity`, L171, first sentence):**
    > `- **Granularity.** Witness cosignature timestamps (C2SP subtree/v1 and composite) are floored whole seconds, and RFC 3161 genTime values are floored to whole seconds.`

---

### CB2 — D51's requirement that every RFC 3161 TSA token be logged in the composite-signed log is missing from normative §7.2

- **Locations:** `SPEC.md` §7.2 (L170) vs. §21 (L548), §22 D51 (L608).
- **Problem:** D51 (L608) mandates *"timestamp authorities are RSA-3072+ or P-384, their tokens logged"*, and §21 (L548) relies on *"every token is logged in the composite-signed log, so a token forged later contradicts the logged one"* as the mitigation for classical TSAs. However, §7.2 (`Attestations`, L170) adds only the key-strength clause (`RSA-3072 or larger, or P-384`) and never specifies that the tokens must be logged into the composite-signed log (in a subsequent seal, since each token hashes the checkpoint it attests).
- **Exact wording:**
  - **§7.2 (`Attestations`, L170, insert immediately after `RSA-3072 or larger, or P-384, D51).`):**
    > `Every TSA token is appended as a record in the composite-signed log (in a subsequent seal, since each token hashes the checkpoint it attests), so a token forged after a classical-key break contradicts the logged one (§21, D51).`

---

## 4. Minor Fixes (with exact wording)

### Cm1 — §16.1 and §16.4 step 4: specify post-quantum pinned witness (and log) keys per D51

- **Locations:** `SPEC.md` §16.1 (L332), §16.4 step 4 (L351).
- **Problem:** Neither §16.1 nor §16.4 step 4 states that the Solve VM's pinned witness keys (and the log key verifying the checkpoint) must be post-quantum per §7.4 / D51 (and that Ed25519 counts for nothing).
- **Exact wording:**
  - **§16.1 (L332):**
    > `**Log prerequisite:** held-out custody and attested evaluation require witness bootstrap phase 2 or 3 (§7.4: at least one external witness with a pinned post-quantum key per D51 and an independent mirror). They do not run in the timestamp-authority or operator-hosted-mirror phase (D48, D49).`
  - **§16.4 step 4 (L351, first sentence):**
    > `4. **Inside the solve VM:** it verifies the HoldoutCommit by inclusion proof against a checkpoint signed by the pinned composite log key (§7.1, D51) and carrying P_k_wit post-quantum cosignatures (C2SP subtree/v1 or composite; Ed25519 counts for nothing, §7.4) from **pinned witness keys** (never a host-supplied root), decrypts, and runs the harness.`

### Cm2 — §7.1 (`Import` and `Signatures`): update `crates/rpl-tlog` coverage note for O27 and D51, and clarify per-batch receipt inclusion proof

- **Locations:** `SPEC.md` §7.1 (L162, L166).
- **Problem:**
  1. §7.1 (L166) cites only `O26` (omitting `O27`, now proved in `lean/ProvenanceLedger/Merkle.lean`), and its `crates/rpl-tlog` coverage note omits D51's post-quantum verification and per-batch receipts even though `crates/rpl-tlog` currently implements only Ed25519 + `cosignature/v1`.
  2. §7.1 (L162) says receipts are signed over a Merkle root of the batch's receipts; noting that each entry's receipt carries a Merkle inclusion proof into that batch root makes per-entry verification explicit.
- **Exact wording:**
  - **§7.1 (`Signatures`, L162, third sentence):**
    > `Receipts are signed once per sequencing batch, over a Merkle root of the batch's receipts (each entry's receipt carries a Merkle inclusion proof into that batch root), which keeps the slower SLH-DSA signing off each entry's path.`
  - **§7.1 (`Import`, L166):**
    > `- **Import (D3, done in v0.3.2, D46):** the log model, its non-equivocation proofs, and the Merkle bridge are in spec/quint/log.qnt and lean/ (O26, O27); the verifier is crates/rpl-tlog, built on Cloudflare Azul's C2SP crates (post-quantum composite and subtree/v1 verification, per-batch receipts, tile-reading, median T_ckpt, and RFC 3161 TSA verification follow in later crate releases). The tlog Rust is built here; the consensus engine depends on it.`

### Cm3 — Appendix E: stale O27 / `A-log` status and incomplete `Where` / `Decision` entries for D50–D52

- **Locations:** `SPEC.md` Appendix E (L719, L725, L727, L740–L742).
- **Problem:** Appendix E has no row recording that O27 was proved (PR #3) and `A-log` is now proved end-to-end (with availability out of scope), leaving L719 and L727 contradicting Header, §6 (`A-log`), and O27. In addition, L725 omits `§22` and `D50`, L740 omits `Header, §7.2, §16, §22, Appendix A`, and L741 omits `Header, §7.6, §22`.
- **Exact wording:**
  - **Replace L725 with:**
    > `| Operator multi-fork pre-timestamping residual on O3 stated for the TSA phase (accepted as a residual by the CTO (2026-12-09, D50)) | §5, §5.1, §6, §7.2, §7.6, O3, §21, §22 | D48 (review fix), D50 |`
  - **Replace L740–L742 and add an O27-proved row right before them:**
    > `| O27 proved in Lean (`lean/ProvenanceLedger/Merkle.lean`, PR #3) with Lean-generated Rust conformance vectors (`merkle_vectors.rs`) and tightened hash assumption (injective leaf/node hashing; domain separation only for `mth_inj`); `A-log` proved end-to-end, availability stated out of scope | Header, §6, §7.1, O27 | D46 |`
    > `| Post-quantum signatures (composite ML-DSA-87 + SLH-DSA log key, per-batch receipts, ML-DSA-44 `subtree/v1` or composite witnesses; Ed25519 counts for nothing; classical RSA-3072+ / P-384 TSAs with logged tokens) | Header, §6, §7.1, §7.2, §7.4, §16, §21, Q7, §22, Appendix A | D51 |`
    > `| drand's BLS12-381 exposure stated as a residual | Header, §6, §7.6, §21, §22 | D52 |`
    > `| D49 confirmed by the CTO | §7.3, §22 | D49 |`

### Cm4 — §6 (`A-tsa`, `A-hash, A-sig`) and Appendix A (`P_tsa_list`): align classical-TSA key rules with D51

- **Locations:** `SPEC.md` §6 (L141, L143), Appendix A (L623).
- **Problem:** `A-hash, A-sig` states *"Signatures are post-quantum (D51)"* without noting the classical-TSA exception; `A-tsa` does not mention RSA-3072+ / P-384 or logged tokens; Appendix A `P_tsa_list` omits the D51 RSA-3072+ / P-384 eligibility rule.
- **Exact wording:**
  - **§6 `A-tsa` (L141, end of Assumption cell):** replace `and their keys are unforgeable` with `and their RSA-3072+ or P-384 keys are unforgeable (tokens are logged in the composite-signed log; §7.2, §21, D51)`.
  - **§6 `A-hash, A-sig` (L143, end of Assumption cell):** append `; RFC 3161 timestamp authorities remain classical RSA-3072+ or P-384, logged (A-tsa, §7.2, §21)`.
  - **Appendix A `P_tsa_list` (L623, Value cell):**
    > `TBD (each signing with RSA-3072 or larger, or P-384, D51); pinned at genesis; changes by `ParamChange` (§7.2, §7.5)`

### Cm5 — §7.6 (`Randomness`): cross-reference D52 (drand BLS12-381 residual)

- **Location:** `SPEC.md` §7.6 (L204).
- **Problem:** §7.6 specifies `drand` and cites D47 and D50, but omits D52.
- **Exact wording (append to L204):**
  > `drand's BLS12-381 signature exposure is a stated residual (A-beacon, §21, D52).`

### Cm6 — §7.3 (`Mirrors`): note D50's deferral of public transparency services

- **Location:** `SPEC.md` §7.3 (L179).
- **Problem:** §7.3 lists *"an existing public append-only transparency service"* as an option under D49 without noting that D50 (L607) declined it for now as mirror and clock (classical keys, unknown usage policy and availability).
- **Exact wording (in L179):** replace `(which satisfies A-mirror if the operator has no admin or rewrite rights)` with `(which satisfies A-mirror if the operator has no admin or rewrite rights; declined for now as mirror and clock under D50)`.

---

## 5. Remaining `*the orchestrator's reading*` Markers (for CTO awareness)

No `pending` markers remain. Only two technical conventions remain marked `*the orchestrator's reading*` (both are mathematically sound and consistent everywhere they appear):

1. **O3 lower-bound boundary:** `round_time(r) ≥ T_late + 1 s + P_clock_skew` (Conventions L13, §7.2 L171, §7.6 L199, O3 L494, App. E L730), matching `crates/rpl-tlog`'s `t + 999 ms + margin < deadline`.
2. **`T_ckpt` even-count median tie-break:** lower middle element `t_{⌊(m−1)/2⌋}` (§7.2 L172, O23 L516, App. E L730), to be pinned by O23's proof.

Confirming or explicitly deferring these to O23 is up to the CTO before tagging `spec-v0.3.2`.

---

## 6. Verdict

**Hold tag until CB1–CB2 and Cm1–Cm6 are applied; no further confirmation round needed once those exact edits land.**

All 15 findings from the v0.3.2 review are cleanly resolved, and the formal claims for O26 and O27 match the verified Lean proofs and Rust conformance tests in this repository. Fixing the two §7.2 blockers (**CB1**: stale `cosignature/v1` / Ed25519 exclusion on time attestations; **CB2**: missing normative requirement to log TSA tokens) together with the six minor consistency fixes (**Cm1–Cm6**) brings the entire document into full alignment with D46–D52.

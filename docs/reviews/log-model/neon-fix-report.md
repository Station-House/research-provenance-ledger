# Fix Report: PR #2 (`fix/log-lift`)

All accepted items from `review/FIX-BRIEF.md` have been implemented and verified on branch `fix/log-lift`. Neither `SPEC.md` nor `review/REVIEW.md` was modified, and Rust edits are strictly limited to doc comments.

---

## Item-by-item changes

### Major findings

- **M1 (`WitnessOk` and `f = 0` bootstrap):**
  - Removed `decide (1 ≤ w.f)` from `WitnessOk` in `lean/ProvenanceLedger/Log.lean` and updated `ok_WitnessOk` accordingly.
  - Added `theorem witnessOk_bootstrap : WitnessOk ⟨1, 1, 0, 0⟩ = true := by decide` alongside the 4-of-5 theorems (`witnessOk_4of5`, `witnessOk_4of5_f2`, `witnessOk_2of3`).
  - Updated `clauses` and its `#guard` suite in `lean/ProvenanceLedger/Witness/Log.lean` (removing the `1 ≤ w.f` clause and `⟨5, 4, 0, 1⟩` rejection, adding `#guard WitnessOk ⟨1, 1, 0, 0⟩ && clauses ⟨1, 1, 0, 0⟩ == [true, true, true, true]`).
  - Reworded `spec/quint/log.qnt`'s 2-of-3 comment to explain that 2-of-3 cannot tolerate any colluding witness (`f ≥ 1`).

- **M2 (Strengthened `inv_relyMirrored` / `relyMirrored`, `relyMirrored_now`, and `rely_split`):**
  - In `spec/quint/log.qnt`, strengthened `inv_relyMirrored` from `mirrored(relyCp)` to `mirror.indices().exists(i => i < actLen and proof(relyCp, mirror[i]))`.
  - In `lean/ProvenanceLedger/Log.lean`, strengthened `inv_relyMirrored`, `Inv.rely`, `Inv.step` (`publish` and `act` cases), `relyMirrored`, and `log_inv` to scope the covering checkpoint to `s.mirror.take s.actLen.toNat`.
  - Added corollary `relyMirrored_now` preserving the weaker conclusion `mirrored s s.relyCp`.
  - Added and proved corollary `rely_split`: if `Reachable N s`, `s.acted = true`, `s.checked c = true`, `x ∈ s.held c`, and `¬ consistent s.relyCp x`, then `s.alarm c = true`. It follows directly from the strengthened `Inv.rely` and `Inv.verified` without any additional invariant clauses, mirroring `log_split`.
  - Added witnesses and `weaken%` drop-proofs in `lean/ProvenanceLedger/Witness/Log.lean` for `relyMirrored_now` (`wit`, `drop_h`, `drop_hd`) and `rely_split` (`wit`, `drop_h`, `drop_hd`, `drop_hc`, `drop_hx`, `drop_hxy`), backed by concrete reachable runs (`relyWaitSt`, `relySplitSt`, `relyUnactedSt`, `relyUncheckedSt`, `relyHonestSt`).

- **M3 (Assumptions and scope table):**
  - Added an **Assumptions and scope** section to `spec/quint/README.md` mapping `A-hash`, `A-sig`, `A-mirror`, `A-witness`, `A-clock`, and static witness/compromised/withheld sets to SPEC §6, and listing out-of-model items (proof withholding, `rpl-receipt/v1` receipts and `P_mmd`, the `P_seal + P_mmd` timing alarm, and the persistent local client cache).
  - Pointed to this table from `spec/quint/log.qnt`'s header and `lean/ProvenanceLedger/Log.lean`'s module docstring.

- **M4 (`dispatch` → `act` / `relyServe` in Rust doc comments):**
  - Updated doc comments in `crates/rpl-tlog/src/lib.rs` (lines 18–20) and `crates/rpl-tlog/src/client.rs` (lines 10 and 919–921) to refer to `relyServe` / `act` instead of `dispatch`. No Rust code or test files were touched.

### Minor findings

- **m1, m2 (Scope boundaries documented):**
  - Documented the decoupled unwitnessed/witnessed layers, one-shot relying party (`relyServe` / `act`), and `compare` being disabled at `GENESIS` (unlike `ClientState::compare`) in `spec/quint/README.md`'s **Assumptions and scope** section. No model change.

- **m3 (`equiv_bound_ok.drop_hw` comment):**
  - Added a comment on `equiv_bound_ok.drop_hw` in `lean/ProvenanceLedger/Witness/Log.lean` noting that it drops the bundled `WitnessOk` predicate and pointing to `equiv_bound_of_lt` for the minimal-hypothesis form (`f < 2k − n`).

- **m5 (CI hardening):**
  - Updated `.github/workflows/lean.yml` to install elan from `https://elan.lean-lang.org/elan-init.sh`, cache `~/.elan` via `actions/cache@v4` keyed on `lean/lean-toolchain` (skipping download on cache hit), and run `lake env lean -DwarningAsError=true AxiomCheck.lean`.
  - Updated `.github/workflows/quint.yml` to run 5 000-sample × 40-step `inv` smoke simulations on all four modules (`log`, `log_k1`, `log_v2`, `log_rely`) and replay all 20 recorded vacuity witnesses with their recorded seeds, verifying both non-zero exit status and `[violation]` output. End-to-end runtime of the full Quint CI script locally is ~28 seconds (well within the 10-minute budget).

- **m6 (Layer terminology and 4-of-5 phrasing):**
  - Clarified across `spec/quint/log.qnt`, `spec/quint/README.md`, `lean/ProvenanceLedger/Log.lean`, and `lean/ProvenanceLedger/Witness/Log.lean` that the two layers are the **unwitnessed layer** (v1) and **witnessed layer** (v2) — distinct from SPEC §5's RPL v1 — and phrased 4-of-5 consistently as "SPEC §7.4's 4-of-5 example".

### Nits

- **n1:** Added `splitOneAlarmSt`, `splitOneAlarmReach`, `#guard`, and `log_split.wit_one_alarm` in `lean/ProvenanceLedger/Witness/Log.lean` mirroring `wit_splitUnmirrored` (only one view mirrored, only one client alarms).
- **n2:** Replaced `#guard runOk 5 ...` on `equivTwoSt` with `theorem equivTwoReach : Reachable 5 equivTwoSt := reach_run (.init _ _) (by decide)`.
- **n3:** Added the stale/truncation comment to `serve` in `spec/quint/log.qnt` matching `crates/rpl-tlog/src/client.rs`.
- **n4:** Fixed `[`spec/quint/log.qnt`](spec/quint/)` → `[`spec/quint/log.qnt`](spec/quint/log.qnt)` in `README.md`.
- **n5:** Added `#print axioms` lines for `accepted_chain`, `honest_consistent`, `equiv_bound`, `equiv_bound_of_lt`, `relyMirrored_now`, and `rely_split` in `lean/AxiomCheck.lean` so all 15 main theorems are printed.

### Follow-up obligations

- Added a **Follow-up obligations** section to `spec/quint/README.md` listing obligations 1–12 (including m4, constructive witness liveness, as #10), one line each, as written in `review/REVIEW.md`.

---

## Build and test results

### Lean

- `cd lean && lake build --wfail` — **pass** (10 jobs, zero warnings).
- `cd lean && lake env lean -DwarningAsError=true AxiomCheck.lean` — **pass** (15 main theorems printed; **248 theorems checked: `propext` and `Quot.sound` only**, zero warnings).

### Quint (Quint 0.35.0, default Rust backend)

- `quint typecheck spec/quint/log.qnt` — **pass**.
- `quint test --main=<m> spec/quint/log.qnt` for `log`, `log_k1`, `log_v2`, `log_rely` — **pass** (11/11 tests passing).
- `quint run --main=<m> --invariant=inv --max-samples=100000 --max-steps=40 spec/quint/log.qnt` (post-M2):
  - `log`: no violation (`8978ms`, seed `0xfb14a315e3276428`)
  - `log_k1`: no violation (`8976ms`, seed `0x59cc68c9fe71f7eb`)
  - `log_v2`: no violation (`9832ms`, seed `0xd9402ac3ca54b6da`)
  - `log_rely`: no violation (`8787ms`, seed `0xac9994886ab789d0`)
- Full `.github/workflows/quint.yml` check (typecheck + 4 test suites + 4 × 5 000-sample `inv` smoke simulations + all 20 recorded vacuity witness replays, including `wit_actDelayed`, `wit_relyWaiting`, `wit_relyForkBlocked`, `wit_actChain`, `wit_equivThree`, and `wit_equivTwoBlocked`) — **pass** (all 20 witnesses violated as expected; total runtime 28s).

---

## Items not run locally

- **Rust (`cargo test` / `cargo doc`):** No Rust toolchain is installed in this environment (per `review/FIX-BRIEF.md`); edits in `crates/rpl-tlog/src/` were restricted to doc comments only for orchestrator verification.
- **GitHub Actions execution:** `.github/workflows/lean.yml` and `.github/workflows/quint.yml` were verified locally via their underlying Lean and Quint commands; GitHub Actions runner execution (including `actions/cache@v4` and elan installation) will run on push/PR.

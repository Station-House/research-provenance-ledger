# Review: Transparency-Log Model and Lean Proofs (PR #2)

## Summary of checks run

- `cd lean && lake build --wfail` — **pass** (10 jobs, zero warnings).
- `cd lean && lake env lean AxiomCheck.lean` — **pass** (228 theorems checked; `propext` and `Quot.sound` only, no `Classical.choice` or `sorryAx`).
- `cd spec/quint && quint typecheck log.qnt` — **pass** (Quint 0.35.0).
- `quint test --main=<m> log.qnt` for `log`, `log_k1`, `log_v2`, `log_rely` — **pass** (11/11 tests passing on the default Rust backend).
- Spot-checked recorded vacuity seeds (`wit_rollbackSeen` on `log`, `wit_relyForkBlocked` on `log_rely`) — both reproduce violations cleanly.

---

## Blockers

None. All Quint tests and Lean proofs build cleanly with `--wfail`, every theorem depends only on `propext` and `Quot.sound`, `Reachable` is the exact reflexive-transitive closure of `logCore`'s nine actions (with instance bounds lifted), and all truncated-subtraction expressions (`2 * K - N ≤ ...`, `w.f < 2 * w.k - w.n`, `w.k + w.g ≤ w.n`, and integer-cast `inv_equiv`/`inv_v2_stall`) have exact integer semantics.

---

## Major findings

### M1. `WitnessOk` adds `1 ≤ w.f` not present in SPEC §7.4, rejecting bootstrap and `2-of-3` at `f = 0`, and leaving it unused
- **Where:** `lean/ProvenanceLedger/Log.lean:856-872, 901-906`; `lean/ProvenanceLedger/Witness/Log.lean:619-636`; `spec/quint/log.qnt:375-377`.
- **Issue:** SPEC §7.4 constrains witness parameters by `2·P_k_wit > P_n_wit`, `f_wit < min(2·P_k_wit − P_n_wit, P_k_wit / 2)`, and `P_n_wit − P_k_wit ≥ g`, and explicitly permits the bootstrap regime (`1-of-1`, `⟨1, 1, 0, 0⟩`, where equivocation requires that witness's collusion, i.e., `f = 0`). `WitnessOk` adds `decide (1 ≤ w.f)` and attributes it to SPEC §7.4 (`Log.lean:856`), rejecting both bootstrap `⟨1, 1, 0, 0⟩` and `2-of-3` with `f = 0, g = 1` (`⟨3, 2, 0, 1⟩`). Furthermore, `1 ≤ w.f` is not needed to rule out degenerate `k = 0` or `n = 0` (`2 * w.f < w.k` already forces `k ≥ 1` and `w.k + w.g ≤ w.n` forces `n ≥ 1`), and `ok_WitnessOk` discards it unused (`obtain ⟨⟨⟨⟨_, _⟩, h3⟩, h4⟩, h5⟩ := h` at `Log.lean:871`). Similarly, `log.qnt:375-377` states that 2-of-3 fails SPEC §7.4 "whatever collusion it claims to tolerate," which holds only for `f ≥ 1`.
  - *(Truncated-subtraction check on the other clauses: `w.f < 2 * w.k - w.n` is exact because `2 * w.k ≤ w.n` gives `w.f < 0 = false`; `2 * w.f < w.k` avoids off-by-one integer division for odd `k`; `w.k + w.g ≤ w.n` avoids `0 ≤ w.n - w.k` succeeding when `k > n` and `g = 0`.)*
- **Suggested fix:** Remove `decide (1 ≤ w.f)` from `WitnessOk`, add a `#guard WitnessOk ⟨1, 1, 0, 0⟩` bootstrap check in `Witness/Log.lean`, and reword `log.qnt:375-377` to say 2-of-3 cannot tolerate any colluding witness (`f ≥ 1`). Alternatively, if `WitnessOk` is meant specifically for post-bootstrap Byzantine tolerance (`f ≥ 1`), state `1 ≤ f` explicitly as an additional non-bootstrap requirement (not part of SPEC §7.4) and include `1 ≤ w.f` in `ok_WitnessOk`'s conclusion.

### M2. `inv_relyMirrored` / `relyMirrored` scopes `mirrored(relyCp)` to the full current `mirror` rather than `mirror.take actLen`
- **Where:** `spec/quint/log.qnt:292-298`; `lean/ProvenanceLedger/Log.lean:424-428, 459-461, 809-816`.
- **Issue:** The docstring of `inv_relyMirrored` (`log.qnt:293-295`) claims: *"the mirror held no two inconsistent checkpoints when it acted (so none inconsistent with its checkpoint either)."* However, `inv_relyMirrored`, `Inv.rely`, and `relyMirrored` only state `mirrored s s.relyCp` (some `m ∈ s.mirror` extends `s.relyCp`), not that `m` was in `s.mirror.take s.actLen.toNat`. From the statement alone, a state with `mirror = [c0, c1]`, `actLen = 1`, `relyCp = c1` satisfies all four clauses even though `c0` (on the mirror when it acted) is inconsistent with `relyCp`. Contrast `Inv.verified` (`Log.lean:450`), which scopes the covering checkpoint to `s.mirror.take (s.cmpLen c).toNat` so `log_split` can compose it. Because `Inv.rely` drops that prefix bound, a relying-party-vs-client split theorem ("if the relying party acted on `relyCp` and a checked client holds an inconsistent checkpoint, the client alarmed") cannot be proved from `relyMirrored` and `log_split`.
- **Suggested fix:** Strengthen `mirrored(relyCp)` in `inv_relyMirrored` to `mirror.indices().exists(i => i < actLen and proof(relyCp, mirror[i]))`, and in `Inv.rely` and `relyMirrored` to `∃ m ∈ s.mirror.take s.actLen.toNat, prefixOf s.relyCp m`. This still implies `mirrored s s.relyCp`, makes the parenthetical claim follow directly from the theorem, and enables a direct relying-party-vs-client consistency corollary.

### M3. Unstated model assumptions and incomplete mapping to SPEC §6
- **Where:** `spec/quint/log.qnt:1-43`; `spec/quint/README.md:1-31`; `lean/ProvenanceLedger/Log.lean:1-84`.
- **Issue:** `log.qnt` states three assumptions/omissions (ideal hash at line 13, `P_seal + P_mmd` timing alarm at lines 26–27, O23 median time at lines 34–35, and §7.5 parameter changes at line 43), and `spec/quint/README.md` lists none. Several load-bearing assumptions of the model are neither stated nor mapped to SPEC §6 IDs:
  1. **Single, non-equivocating, append-only mirror:** `log.qnt:18` calls the mirror "an independent append-only channel" without linking to `A-mirror`, stating that every reader sees the same `mirror` contents (no split-view mirror), or noting that SPEC §7.3's per-witness mirrors are collapsed into one shared list.
  2. **Unforgeable signatures (`A-sig`):** Only `sign` adds to `issued` and only `cosign` adds to `cosigned`; never stated or matched to `A-sig`.
  3. **Hash collision resistance & Merkle proof soundness (`A-hash`):** Idealizing `root` as the history assumes both `A-hash` and soundness/completeness of RFC 6962 consistency proofs; `A-hash` is not named.
  4. **Proof availability for `inv_noFalseAlarm`:** Because `proof(a, b)` is the pure predicate `prefixOf(a, b)`, the sequencer cannot withhold a valid consistency proof for a genuine extension. In `crates/rpl-tlog/src/client.rs:42-43`, withholding a proof triggers an alarm even on a single consistent history, so `noFalseAlarm` implicitly assumes honest proof serving as well as a single history.
  5. **Persistent trusted local client cache:** `held` is never lost between calls (`client.rs:442, 458` states this explicitly; the model does not).
  6. **Static witness membership and static `compromised`/`withheld` sets:** No key rotation, membership changes, or dynamic availability.
  7. **`A-clock`:** O23 is mentioned at `log.qnt:35`, without linking to `A-clock` / `A-witness`.
- **Suggested fix:** Add a short "Assumptions and scope" table to `spec/quint/README.md` (referenced from `log.qnt` and `Log.lean`) mapping every modelled assumption to its SPEC §6 ID (`A-hash`, `A-sig`, `A-mirror`, `A-witness`, `A-clock`) and explicitly listing the out-of-model assumptions above.

### M4. Stale `dispatch` action name in `crates/rpl-tlog` docs refers to an action not defined in the repository
- **Where:** `crates/rpl-tlog/src/lib.rs:19` (modified in this PR); `crates/rpl-tlog/src/client.rs:10, 919`.
- **Issue:** All three docstrings state that `ClientState::gate` corresponds to the model's `dispatch` action (e.g., `lib.rs:19`: *"one-to-one with the model's `serve`, `compare` and `dispatch` actions"*). In `spec/quint/log.qnt` and `lean/ProvenanceLedger/Log.lean`, the relying party's actions are named `relyServe` and `act`; `dispatch` is not defined anywhere in `spec/` or `lean/`.
- **Suggested fix:** Update `crates/rpl-tlog/src/lib.rs:19` and `crates/rpl-tlog/src/client.rs:10, 919` to refer to `act` (and `relyServe`).

---

## Minor findings

### m1. v1 and v2 are decoupled in `logCore`, and the relying party is one-shot
- **Where:** `spec/quint/log.qnt:142-168, 194-230`; `lean/ProvenanceLedger/Log.lean:338-345`.
- **Issue:** `publish`, `serve`, and `relyServe` accept any `cp ∈ issued` without checking `cosigners(cp).size() >= K`, and `cosign` never triggers `publish`. While leaving `publish`/`serve` unguarded makes the v1 invariants stronger, it means the model does not capture SPEC §7.3's witness-driven mirroring (honest witnesses publishing checkpoints they cosign) or `rpl-tlog`'s requirement that clients only process `CosignedCheckpoint`s. Likewise, `relyServe`/`act` models a single one-shot relying party rather than repeated gating across checkpoints (`ClientState::gate`).
- **Suggested fix:** Note this decoupling explicitly in `spec/quint/README.md` / `log.qnt`, and optionally add a one-line Lean corollary of `log_equiv` showing that two `K`-cosigned checkpoints are consistent whenever `cnt N s.compromised < 2 * K - N` (even without consulting a mirror).

### m2. `compare` is disabled at `GENESIS`, slightly narrower than `ClientState::compare`
- **Where:** `spec/quint/log.qnt:181`; `lean/ProvenanceLedger/Log.lean:340` vs. `crates/rpl-tlog/src/client.rs:762-867`.
- **Issue:** In the model, `compare(c)` requires `last(held(c)) != GENESIS`, so a fresh client cannot detect a forked mirror before receiving a checkpoint. In `rpl-tlog`, `ClientState::compare` is allowed at genesis (returning `NothingHeld` while still checking/pinning the mirror and alarming on `MirrorFork`, which is required before calling `gate`).
- **Suggested fix:** Document this harmless difference in `spec/quint/README.md` or `client.rs`, or relax `compare`'s guard to allow checking `forked` at genesis (leaving `checked` false when `l == GENESIS`).

### m3. `equiv_bound_ok` has a stronger hypothesis than needed (documented via `equiv_bound_of_lt`)
- **Where:** `lean/ProvenanceLedger/Log.lean:892-906`; `lean/ProvenanceLedger/Witness/Log.lean:646-680`.
- **Issue:** `equiv_bound_ok` requires all five conjuncts of `WitnessOk w = true`, whereas only `w.f < 2 * w.k - w.n` is used. Providing `equiv_bound_of_lt` alongside it makes this transparent, though `equiv_bound_ok.drop_hw` only tests dropping the entire bundled `WitnessOk` predicate rather than its individual clauses.
- **Suggested fix:** Once M1 is addressed, add a one-line comment on `equiv_bound_ok.drop_hw` pointing to `equiv_bound_of_lt` as the minimal-hypothesis form.

### m4. Positive witness liveness (`≤ N − K` withholding allows progress) is witnessed on one instance, not proved
- **Where:** `spec/quint/log.qnt:289-290, 356-357`; `lean/ProvenanceLedger/Log.lean:793-797`; `lean/ProvenanceLedger/Witness/Log.lean:150-152`.
- **Issue:** `log_stall` / `inv_v2_stall` proves the stall boundary (`> N − K` withholding prevents any non-genesis checkpoint from reaching `K` cosignatures). The complementary liveness statement — that whenever `cnt N w + K ≤ N`, a non-genesis checkpoint *can* reach `K` cosignatures from `initWithW c w` — is only witnessed at 4-of-5 (`wit_oneWithheldCosigned`, `fourSt`), not proved for arbitrary `N, K, w`.
- **Suggested fix:** Add a short constructive Lean theorem `log_liveness_witness` proving reachability of a `K`-cosigned non-genesis checkpoint whenever `cnt N w + K ≤ N`.

### m5. CI workflows work on `ubuntu-latest`, with minor hardening opportunities
- **Where:** `.github/workflows/lean.yml:13-21`; `.github/workflows/quint.yml:16-26`.
- **Issue:** Both workflows will execute cleanly on `ubuntu-latest`. Three small gaps:
  1. `quint.yml` runs `quint typecheck` and `quint test` only; it does not run a smoke simulation of `inv` or replay any of the 20 recorded `wit_*` vacuity seeds (so `spec/quint/README.md`'s witness table can drift unchecked).
  2. `lean.yml:15` installs elan from `https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh` rather than the canonical `https://elan.lean-lang.org/elan-init.sh`, and does not cache `~/.elan`.
  3. `lean.yml:21` runs `lake env lean AxiomCheck.lean` without `-DwarningAsError=true`.
- **Suggested fix:** Switch `lean.yml:15` to `https://elan.lean-lang.org/elan-init.sh`, add `-DwarningAsError=true` to the `AxiomCheck.lean` step (and optionally cache `~/.elan` on `lean/lean-toolchain`), and consider adding a fast step in `quint.yml` replaying the fast vacuity witness seeds and a short `inv` simulation.

### m6. "v1" terminology conflicts with `SPEC.md`, and 4-of-5 is overstated as fixed by SPEC §7.4
- **Where:** `spec/quint/log.qnt:6-8, 32, 440`; `spec/quint/README.md:18-19, 29`; `lean/ProvenanceLedger/Log.lean:10-11, 879`.
- **Issue:** In `SPEC.md` §5 and D4, "v1" refers to version 1 of the full RPL (which already includes witness bootstrap), whereas in `log.qnt`, `spec/quint/README.md`, and `Log.lean`, "v1" means "the log without witnesses" and "v2" means "adding k-of-n witnesses." Also, `log.qnt:32, 440`, `spec/quint/README.md:29`, and `Log.lean:879` write "SPEC §7.4's witnesses are 4-of-5" / "as SPEC §7.4 sets it," whereas SPEC §7.4 gives 4-of-5 as an example and Appendix A (`SPEC.md:594`) leaves `P_k_wit`/`P_n_wit` as `TBD`.
- **Suggested fix:** Clarify that "v1/v2" here are model layers (unwitnessed vs. witnessed log), not SPEC §5's RPL v1, and phrase 4-of-5 as "SPEC §7.4's 4-of-5 example."

---

## Nits

- **n1 (`lean/ProvenanceLedger/Witness/Log.lean:416-419`):** `log_split.wit` uses `splitSt`, where *both* clients alarm. Adding a second witness mirroring `log.qnt`'s `wit_splitUnmirrored` (only one view mirrored, so only one client alarms) would show that the disjunctive conclusion `alarm c1 = true ∨ alarm c2 = true` cannot be strengthened to `∧`.
- **n2 (`lean/ProvenanceLedger/Witness/Log.lean:135-141`):** `equivTwoSt` checks `#guard runOk 5 ...` instead of proving `theorem equivTwoReach : Reachable 5 equivTwoSt` like the other runs in the file.
- **n3 (`spec/quint/log.qnt:126-127, 157-159`):** `serve` ignores a strict prefix as stale; adding a one-line comment matching `crates/rpl-tlog/src/client.rs:286-287` (pure truncation is indistinguishable from a stale cache and is left to receipts/MMD) would prevent reader confusion.
- **n4 (`README.md:16`):** Link `[`spec/quint/log.qnt`](spec/quint/)` uses a filename as link text while pointing to the directory; either target `spec/quint/log.qnt` directly or label it `spec/quint/`.
- **n5 (`lean/AxiomCheck.lean:14-22`):** `#print axioms` lists 9 of the 13 main theorems (omitting `accepted_chain`, `honest_consistent`, `equiv_bound`, `equiv_bound_of_lt`), even though `#check_axioms` verifies all 228 theorems. Printing all 13 makes the log output match `Log.lean`'s summary table.

---

## Theorem & witness checklist

| Theorem (`Log.lean`) | Matches docstring? | Minimal / non-vacuous? | `Witness/Log.lean` `.wit` + `.drop_*`? |
|---|---|---|---|
| `accepted_chain` | Yes (`Pairwise` + reflexive = `i ≤ j`) | Yes | Yes (`wit`, `drop_h`) |
| `log_rollback` | Yes | Yes | Yes (`wit`, `drop_h`, `drop_hx`, `drop_hy`, `drop_hxy`) |
| `log_split` | Yes | Yes | Yes (`wit`, `drop_h`, `drop_h1`, `drop_h2`, `drop_hx`, `drop_hy`, `drop_hxy`) |
| `log_mirror` | Yes (`(-1).toNat = 0` rules out uncompared) | Yes | Yes (`wit`, `drop_h`, `drop_hm`, `drop_hm'`, `drop_hn`) |
| `honest_consistent` | Yes (even without `wi < N`) | Yes | Yes (`wit`, `wit_chain`, `drop_h`, `drop_hc`, `drop_hx`, `drop_hy`) |
| `log_equiv` | Yes (exact `2*K - N` bound, no `issued` hyp needed) | Yes | Yes (`wit`, `drop_h`, `drop_hxy`, `drop_hx`, `drop_hy`) |
| `equiv_bound` | Yes | Yes | Yes (`wit`, `drop_hA`, `drop_hB`, `drop_hon`) |
| `equiv_bound_of_lt` | Yes | Yes | Yes (`wit`, `drop_hf`, `drop_h`, `drop_hxy`, `drop_hx`, `drop_hy`) |
| `equiv_bound_ok` | Yes (modulo M1 on `WitnessOk`) | `WitnessOk` stronger than needed (m3); documented | Yes (`wit`, `drop_hw`, `drop_h`, `drop_hxy`, `drop_hx`, `drop_hy`) |
| `log_stall` | Yes (exact integer threshold `N < |W| + K`) | Yes | Yes (`wit`, `drop_h`, `drop_hW`, `drop_hcp`) |
| `noFalseAlarm` | Yes (assuming honest proof serving, M3) | Yes | Yes (`wit`, `wit_intermediate`, `drop_h`, `drop_hcons`) |
| `relyMirrored` | Mostly — prefix scoping gap for mirror consistency (M2) | Yes | Yes (`wit`, `wit_chain`, `drop_h`, `drop_hd`) |
| `log_inv` | Yes (literal match to all 7 `log.qnt` conjuncts) | Yes | Yes (`wit`, `drop_h`, plus per-conjunct witnesses) |

- **Quint vacuity witnesses (`spec/quint/README.md`):** All 20 `wit_*` properties defined in `spec/quint/log.qnt:306-372` are recorded in `spec/quint/README.md:80-99` as `violated` with module, samples, steps, and seed.

---

## Proposed follow-up obligations

1. **Merkle consistency-proof bridge (ideal hash → RFC 6962 `tlog-tiles`):** Under `A-hash`, prove that a valid RFC 6962 consistency proof (`rpl-tlog::checkpoint::verify_extends`) exists between two tree heads if and only if the first's leaf sequence is a prefix of the second's.
2. **Inclusion receipts, truncation, and maximum merge delay (SPEC §7.1, §7.3, O9a):** Model `rpl-receipt/v1` receipts, seal ticks, and `P_seal + P_mmd` timers, proving every receipted entry is mirrored within `P_mmd` (and every accepted checkpoint within `P_seal + P_mmd`) or raises an attributable fault / `UnmirroredOverdue` alarm, including under pure log truncation.
3. **Witness cosignature median time accuracy (SPEC §7.2, O23):** Model `cosignature/v1` timestamps with clock skew `P_clock_skew` and prove that under `2 · f_wit < P_k_wit`, the median `T_ckpt` lies between the minimum and maximum honest witness timestamps.
4. **Mirror equivocation, rewrites, and multi-mirror federation (SPEC §7.3, A-mirror):** Model per-witness mirrors and an adversarial mirror that may rewrite or split views across readers, proving what `rpl-tlog`'s SHA-256 `mirror_chain` pin catches (self-rewrite) versus what requires `A-mirror` or cross-mirror comparison.
5. **Coupled v2 client/mirror acceptance and witness-driven mirroring (SPEC §7.3–7.4):** Model `publish`, `serve`, and `relyServe` requiring `K`-cosigned checkpoints and honest witnesses publishing checkpoints they cosign, proving client non-equivocation without a mirror under `f < 2k − n` and publication to at least `K − f` honest mirrors.
6. **Relying-party-vs-client consistency and repeated gating (`ClientState::gate`):** Model repeated relying-party gating and prove that if a relying party acts on `cp` and any checked client holds an inconsistent checkpoint, the client alarms (and no two relying parties act on inconsistent checkpoints).
7. **Compact `mirror_max` and partial-fetch refinement (`client.rs` → `log.qnt`):** Prove that `ClientState::compare`'s $O(1)$-state `mirror_max` check refines `log.qnt`'s all-pairs mirror fork/clash check, and state the exact security boundary of `start > 0` head-only partial fetches.
8. **Proof withholding by an adversarial sequencer:** Model a proof source that may return `None` (`ConsistencyProofs`), proving that proof withholding never causes silent split views (it raises an alarm) and scoping `noFalseAlarm` to a sequencer that both signs one history and serves valid proofs.
9. **Witness key rotation and `ParamChange` epoch transitions (SPEC §7.4–7.5, O16):** Model multi-key witnesses (counted once per witness name, as in `rpl-tlog::witness`) and `ParamChange` updates to `(P_k_wit, P_n_wit)` after `P_param_delay`, proving non-equivocation across epoch boundaries.
10. **Constructive witness liveness (SPEC §7.4):** Prove that for arbitrary `N, K, w` with `cnt N w + K ≤ N` and an honest sequencer, every appended checkpoint can gather `K` cosignatures (the positive counterpart to `log_stall`).
11. **Multi-log origin isolation (`Alarm::WrongLog`):** Model multiple log origins and prove checkpoints from another origin cannot enter a client's accepted chain or mirror pin.
12. **Independent kernel checking in CI (SPEC §18.4):** Run `lean4checker` (or an exported-environment check) in `.github/workflows/lean.yml` alongside `AxiomCheck.lean`.

---

## Verdict

**Approve with minor/major follow-up fixes (no blockers).** The Quint model and its unbounded stdlib-only Lean proofs are clean, faithful on the core v1/v2 mechanisms, axiom-clean (`propext` and `Quot.sound` only), and exceptionally well-witnessed (`weaken%` drop proofs for every hypothesis plus all 20 Quint vacuity witnesses reproduced). Address **M1–M4** before or immediately after merge — especially aligning `WitnessOk` with SPEC §7.4's bootstrap allowance (M1), tightening `inv_relyMirrored` to the `actLen` mirror prefix (M2), documenting the model's SPEC §6 assumptions in `spec/quint/README.md` (M3), and fixing the stale `dispatch` references in `crates/rpl-tlog` (M4).

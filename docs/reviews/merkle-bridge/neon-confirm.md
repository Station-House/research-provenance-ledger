# Confirmation: PR #3 after the fix round (`c6dcccf`, `8961360`, `745c190`)

**Checks run:**
- `cd lean && lake build --wfail` — PASS (0 warnings, 14 jobs).
- `cd lean && lake build --wfail merkle-vectors` — PASS (0 warnings, 11 jobs).
- `cd lean && lake env lean -DwarningAsError=true AxiomCheck.lean` — PASS (716 theorems checked: `propext` and `Quot.sound` only).
- `cd lean && lake exe merkle-vectors --check ../crates/rpl-tlog/tests/vectors/merkle.txt` — PASS (`up to date (22385 vectors)`).
- `cargo test -p rpl-tlog --test merkle_vectors` — not executed locally (`cargo`/`rustc` is not installed in this environment); `crates/rpl-tlog/tests/merkle_vectors.rs` was audited statically against `crates/rpl-tlog/src/` and `review/azul-tlog_core/src/lib.rs`.

---

## Resolved

### B1 — O27 (2): arbitrary well-formed tree heads (`lean/ProvenanceLedger/Merkle.lean:1510-2413`, `lean/ProvenanceLedger/Witness/Merkle.lean:881-1572`)
- **Arbitrary roots:** `Head β` (`Merkle.lean:2295-2298`) is `{ origin : String, size : Nat, root : β }` with no `∃ L, root = mth H L` constraint. `Head.WellFormed` (`Merkle.lean:2301`) is `a.size = 0 → a.root = H.empty`, matching `crates/rpl-tlog/src/checkpoint.rs:51-53` and `client.rs:58, 71-79`. `Extends` (`Merkle.lean:2305-2306`) is `a.origin = b.origin ∧ ∃ proof, verifyConsistency H proof b.size b.root a.size a.root = true`, and `Includes` (`Merkle.lean:2309-2310`) is `∃ proof, verifyInclusion H proof a.size a.root i (H.leaf d) = true`.
- **Top-down characterisations and theorems:** `NodeAt` (`1515-1524`), `PathAt` (`1654-1664`), and `ExtAt` (`1874-1884`) characterise `verifyConsistency` (`verifyConsistency_iff` `2053-2064`, `verifyConsistency_zero_iff` `2067-2082`, `extends_iff` `2312-2337`) and `verifyInclusion` (`verifyInclusion_iff_nodeAt` `2086-2093`, `includes_iff` `2339-2341`) without decomposing opaque perfect subtrees. Over arbitrary heads:
  - `extends_refl` (`Merkle.lean:2344-2349`): requires only `ha : a.WellFormed H` (no hash hypothesis).
  - `extends_trans` (`Merkle.lean:2352-2365`): arbitrary heads, under `NodeInj` alone.
  - `extends_prefix_chain` (`Merkle.lean:2369-2388`): arbitrary heads, under `NodeInj` alone.
  - `includes_unique` (`Merkle.lean:2392-2395`): arbitrary head, under `LeafInj` and `NodeInj`.
  - `includes_of_extends` (`Merkle.lean:2398-2404`): arbitrary heads, under `NodeInj` alone.
  - `extends_includes_unique` (`Merkle.lean:2409-2412`): arbitrary heads, under `LeafInj` and `NodeInj`.
- **Sufficiency for `crates/rpl-tlog`'s `ClientState`:**
  - `extends_iff` (`Merkle.lean:2312-2314`) matches both `checkpoint::verify_extends` (`checkpoint.rs:55-60`) and `client::extends` (`client.rs:63-87`) case by case: origin equality, `a.size ≤ b.size`, the `size = 0` genesis/empty-hash checks (`a.root = H.empty` and `b.size = 0 → b.root = H.empty`), equal-size root equality (`extAt_self`, `1886`), and consistency proof existence for `0 < a.size < b.size`.
  - `ClientState::serve` (`client.rs:575-610`) relies on `extends_refl` (for `*cp == self.latest` on well-formed `self.latest`), `extends_trans` (keeping accepted checkpoints a prefix chain up to `self.latest`), `Extends a b → a.size ≤ b.size`, and equal-size symmetry/antisymmetry (both immediate from `extends_iff` + `extAt_self`).
  - `ClientState::compare` (`client.rs:789-831, 860-888`) and `ClientState::gate` (`client.rs:929-972`) compress the unforked mirror history to `mirror_max` and compare `self.latest` / `cp` only against `mirror_max` (`client.rs:824-825`). That reduction is justified directly by `extends_trans` (extending `mirror_max` preserves prefixhood of every earlier mirrored checkpoint; a `Pending`/`Wait` checkpoint extending `mirror_max` extends every mirrored checkpoint; any checkpoint covered by an earlier mirrored checkpoint extends to `mirror_max`) and `extends_prefix_chain` (any `Verified`/`Act` checkpoint extending to `mirror_max` is consistent with every mirrored checkpoint), plus `extends_refl` / `extends_iff` for equal-size and `size = 0` cases (including rejecting malformed `(o, 0, root ≠ EMPTY_HASH)`).
  - Receipt entry binding (`receipt.rs:204-237`) is covered by `includes_unique`, `includes_of_extends`, and `extends_includes_unique` (with `i < a.size` implied by `includes_iff`).
- **Counterexample witnesses (`Witness/Merkle.lean:881-1572`):**
  - `collide` (`889-891`) is leaf-injective (`collide_leafInj`, `893`) and domain-separated, violating only `NodeInj` via the single collision `collide.node (.node (lf 1) (lf 2)) (lf 3) = .node (lf 7) (lf 8) = R₃` (`collide_not_nodeInj`, `895-896`).
  - All `collide`-based `drop_hn` witnesses (`extends_trans.drop_hn` `939-953`, `extends_prefix_chain.drop_hn` `976-984`, `includes_unique.drop_hn` `1013-1017`, `includes_of_extends.drop_hn` `1036-1050`, `extends_includes_unique.drop_hn` `1079-1084`, and the internal `extAt_*`/`nodeAt_*` `drop_hn`s `1421-1522`) are sound, non-vacuous, and kernel-checked (`decide +kernel`).
  - All other `drop_` witnesses (`extends_refl.drop_ha` `917-922`, `drop_hab`/`drop_hbc`/`drop_hac`/`drop_hl`/`drop_h₁`/`drop_h₂`/`drop_h`, `noSep_alias` `1156-1158`, `mth_inj.drop_hH` `1563-1566`, and every helper lemma in `Arbitrary`) are sound and give 100% hypothesis coverage across the new sections.

### M1 — `origin` equality (`lean/ProvenanceLedger/Merkle.lean:27-31, 2277-2310, 2415-2452`)
- `Head` carries `origin : String` (`Merkle.lean:2296`), `Extends` requires `a.origin = b.origin` (`Merkle.lean:2306`), and `headOf` / `extends_headOf_iff` / `includes_headOf_iff` / `extends_headOf_iff_prefixOf` (`Merkle.lean:2415-2452`) bridge origin-bearing heads of histories to `Log.lean`'s `prefixOf`. `Includes` is documented as matching `receipt_status` once origins match (`Merkle.lean:29-31, 2280-2282`).

### M2 — Domain-separation prose and redundant `ha` (`lean/ProvenanceLedger/Merkle.lean:54-71, 2241-2271, 2456-2489`; `lean/ProvenanceLedger/Witness/Merkle.lean:7-24, 346-365, 1156-1158, 1560-1571`; `lean/README.md:51-57`)
- `mth_inj` is proved under `H.CollisionFree` (`Merkle.lean:2241-2271`), with `mth_inj.drop_hH` via `noSep` (`Witness/Merkle.lean:1563-1566`).
- `ha : Wf a` is removed from `accepts_iff_prefixOf_of_collisionFree` (`Merkle.lean:2456-2489`); both remaining hypotheses (`hH`, `hb`) have `drop_` witnesses (`Witness/Merkle.lean:351-365`), closing the open caveat in `Witness/Merkle.lean:7-24`.
- `noSep_alias` (`Witness/Merkle.lean:1156-1158`) witnesses wire leaf/node aliasing without domain separation.
- Prose in `Merkle.lean:54-71` and `lean/README.md:51-57` accurately states what `LeafInj + NodeInj`, `CollisionFree`, and `hb : Wf b` each buy.

### m1 — IETF draft / section citations (`lean/ProvenanceLedger/Merkle.lean:19-25`; `lean/README.md:24-28`)
- Both files now cite `draft-ietf-plants-merkle-tree-certs-03 §4.3.2` for `evaluate_subtree_inclusion_proof` and `draft-davidben-tls-merkle-tree-certs-06 §4.3.2` for `verify_subtree_consistency_proof`.

### m2 — `PROOF(m, Dn)` completeness at `m = 0` (`lean/README.md:39-41`)
- Now distinguishes Azul's `consistency_proof` (every `m ≤ n`) from RFC 6962's `PROOF(m, Dn)` (`0 < m ≤ n`).

### m3 — Internal "Brief item" table header (`lean/ProvenanceLedger/Merkle.lean:75-88`)
- Replaced with `O27` and cross-referenced to `SPEC §20's O27` `(1)` and `(2)`.

### m4 — `AxiomCheck.lean` `#print axioms` list (`lean/AxiomCheck.lean:30-67`)
- Added `#print axioms` for the four previously omitted theorems (`consistency_iff`, `inclusion_iff`, `accepts_iff_prefixOf`, `accepts_iff_prefixOf_of_collisionFree`, lines 44-51) plus `mth_inj` and the new wire-head theorems (`52-67`). All 716 theorems pass `#check_axioms`.

### m5 — `consistencyFrom_pos.wit` (`lean/ProvenanceLedger/Witness/Merkle.lean:794-800`)
- Replaced with the accepting instance `[lf 1, lf 0]` on `(0, 1, 1)` with `N01, N01`, plus `#guard consistencyFrom F [lf 1, lf 0] (0, 1, 1) N01 N01` confirming both sides hold (`True ↔ True`).

### m6 — Rust conformance to the Lean model (`lean/MerkleVectors.lean`, `crates/rpl-tlog/tests/merkle_vectors.rs`, `crates/rpl-tlog/tests/vectors/merkle.txt`, `.github/workflows/lean.yml:29-30`, `lean/README.md:59-77`)
- **Does it really tie Rust to the Lean model? Yes.**
  - `lean/MerkleVectors.lean` computes all 22,385 vectors directly from `Merkle.lean`'s `consistencyProof`, `path`, `verifyConsistency`, and `verifyInclusion` over `Term.model Nat`, and `.github/workflows/lean.yml:29-30` enforces `lake exe merkle-vectors --check ../crates/rpl-tlog/tests/vectors/merkle.txt` in CI.
  - `crates/rpl-tlog/tests/merkle_vectors.rs` evaluates the exact same prefix `Term`s with SHA-256 (`record_hash`, `node_hash`, `EMPTY_HASH`) and checks:
    - `GC` (769) / `GI` (642): exact proof equality between `tlog_core::{consistency_proof, inclusion_proof}` and Lean's `consistencyProof` / `path` over `{0, 1}^n` for `n ≤ 6`.
    - `C` (6,422; 2,189 accepted, 4,233 rejected): `tlog_core::verify_consistency_proof` and `rpl_tlog::checkpoint::verify_extends` (matching origin agrees with Lean; mismatched origin rejected), covering `n' = 0` (86, including malformed `(0, root ≠ EMPTY_HASH)`), `m = 0` (1,242), `m > n'` (168), `m = n'` (1,126), 10 mutation classes, and opaque non-`MTH` wire roots where `n' ≠ |Dr|` (338 accepted, including `m > 0` opaque right subtrees).
    - `I` (14,552; 1,026 accepted, 13,526 rejected): `tlog_core::verify_inclusion_proof`, covering `n' = 0` (84), `i ≥ n'` (3,708), `leaf = EMPTY_HASH` (4,016), wrong leaf/root, and all mutation classes.
  - Parameter orders and mutation semantics in `merkle_vectors.rs:92-120, 149-220` match `MerkleVectors.lean:62-80` and `tlog_core`'s API (`lib.rs:433, 526, 894, 985`) line for line.

### m7 — Path consistency in `lean/README.md` (`lean/README.md:15, 55, 61`)
- Consistently uses `ProvenanceLedger/Witness/Merkle.lean`.

---

## Not resolved

None. All of B1, M1, M2, and m1–m7 are resolved.

---

## New issues (non-blocking)

1. **CLI footgun in `lean/MerkleVectors.lean:112-128` (minor):** Running `lake exe merkle-vectors --check` without a `<file>` argument matches `| [path] =>` (`MerkleVectors.lean:122`) and silently writes a 22,385-line file literally named `--check` in the working directory (exit code `0`) instead of printing usage and exiting `2`. CI (`.github/workflows/lean.yml:30`) and `lean/README.md:73` pass the `<file>` path so CI is unaffected, though `crates/rpl-tlog/tests/merkle_vectors.rs:5` cites `` `lake exe merkle-vectors --check` `` without `<file>`, making this easy to hit manually. Guarding `["--check"]` (or any `-`-prefixed `path`) before `| [path] =>` fixes it.
2. **Minor non-blocking coverage notes on conformance vectors:**
   - `MerkleVectors.lean:72` always computes `old_root` as `mth F (Do.take m)`, which is always `.empty` when `m = 0`; so `m = 0` with `old_root ≠ EMPTY_HASH` is not exercised by `merkle.txt` (whereas `n' = 0` with `new_root ≠ EMPTY_HASH` is).
   - `merkle_vectors.rs` checks `rpl_tlog::checkpoint::verify_extends` and `tlog_core::verify_inclusion_proof` directly rather than `rpl_tlog::client::extends` or `rpl_tlog::receipt::receipt_status` (consistent with `lean/README.md:67`, and those wrappers are tested in `rpl-tlog`'s own suite).

---

## Verdict

**Approve (ready to merge and discharge SPEC §20 O27, pending CI's `cargo test -p rpl-tlog --test merkle_vectors` pass).**

Every blocker, major, and minor finding from `review/REVIEW.md` is cleanly resolved. O27 (1) and O27 (2) are both proved over arbitrary well-formed signed heads with origin equality, axiom-clean (`propext` and `Quot.sound` only across all 716 theorems), backed by sound `collide`/`noSep` counterexamples for every hypothesis, and tied to `tlog_core` / `rpl-tlog` via 22,385 CI-checked conformance vectors. The only new finding is the minor `--check` no-arg CLI footgun in `lean/MerkleVectors.lean:122`.

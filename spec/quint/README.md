# Quint models

`log.qnt` models the transparency log (SPEC §7): an adversarial sequencer that may rewrite or
fork its history, clients that check consistency proofs, the public checkpoint mirror (§7.3),
k-of-n witnesses (§7.4), and a relying party that acts on a checkpoint only once it is mirrored.
Its `inv` has seven conjuncts:

| Conjunct | What it says |
|---|---|
| `inv_rollback` | a client's accepted checkpoints form a prefix chain, and a client served two inconsistent checkpoints has alarmed |
| `inv_split` | of two clients holding inconsistent checkpoints, both having compared with the mirror, one has alarmed |
| `inv_mirror` | a client that compared with the mirror while it held two inconsistent checkpoints has alarmed |
| `inv_equiv` | two inconsistent checkpoints with K cosignatures each need at least 2K − N compromised witnesses; an honest witness's cosignatures are pairwise consistent |
| `inv_noFalseAlarm` | while the sequencer signs a single history, no client alarms |
| `inv_v2_stall` | with more than N − K witnesses withholding, no checkpoint past genesis gathers K cosignatures |
| `inv_relyMirrored` | the relying party acts only on a checkpoint covered by the mirror prefix it saw (`< actLen`), and not while that prefix is forked |

Two model layers are checked (distinct from SPEC §5's RPL v1): the **unwitnessed layer** (labelled
v1 in comments: sequencer signature, client checks, mirror, §7.3) and the **witnessed layer** (v2,
as in `log_v2` and `inv_v2_stall`: adding k-of-n witness cosignatures, §7.4).

Quint checks these on small instances; `lean/ProvenanceLedger/Log.lean` proves every conjunct
for every reachable state with no bound on the run, the histories, the clients, the mirror or
the witness parameters.

| Module | Witnesses | K | What it is for |
|---|---|---|---|
| `log` | 3 | 2 | the unwitnessed-layer properties (rollback, split view, the mirror) |
| `log_k1` | 2 | 1 | `2K ≤ N`: an equivocation needs no witness key |
| `log_v2` | 5 | 4 | SPEC §7.4's 4-of-5 example: equivocation needs three keys; one withheld cosignature is tolerated, two stall the log |
| `log_rely` | 1 | 1 | the relying party |

## Assumptions and scope

| SPEC §6 ID / assumption | How `log.qnt` and `Log.lean` handle it |
|---|---|
| `A-hash` | Idealized: a checkpoint's `root` is the full history list and `proof(a, b)` is `prefixOf(a, b)`, assuming SHA-256 collision resistance and RFC 6962 consistency-proof soundness/completeness. |
| `A-sig` | Unforgeable signatures: only `sign` adds to `issued` and only `cosign` adds to `cosigned`. |
| `A-mirror` | One shared, append-only `mirror` list seen identically by every reader (no split-view or rewriting mirror), collapsing SPEC §7.3's per-witness mirrors into a single channel. |
| `A-witness` | Safety (`f < 2k − n`) and liveness (`n − k ≥ g`) witness bounds are modelled; the clock-skew and median-time clause (`2f < k`) is checked in `WitnessOk` (`Log.lean`) but timestamps are out of model. |
| `A-clock` | Out of model (O23 median cosignature time `T_ckpt`, SPEC §7.2). |
| Static membership & fault sets | Fixed `WITNESSES`, `K`, `N`, `compromised`, and `withheld` chosen at `init`; no key rotation, dynamic availability, or SPEC §7.5 `ParamChange` epoch transitions. |

**Out of model and deliberate scope boundaries:**

- **Proof withholding:** `proof(a, b)` is a pure predicate, so the sequencer cannot withhold a valid consistency proof for a genuine extension. Consequently, `inv_noFalseAlarm` / `noFalseAlarm` assumes an honest proof source in addition to a single signed history (in `rpl-tlog`, withholding a proof triggers an alarm).
- **Inclusion receipts and MMD:** `rpl-receipt/v1` receipts and the maximum merge delay (`P_mmd`, SPEC §7.1, O9a), including detecting pure log truncation, are out of model.
- **Timing alarm:** The verifier CLI's `P_seal + P_mmd` unmirrored-overdue alarm (SPEC §7.3) is timing, assumed rather than modelled.
- **Persistent local client cache:** A client's `held` checkpoints are never lost or rolled back locally between calls.
- **Decoupled unwitnessed and witnessed layers:** `publish`, `serve`, and `relyServe` accept any `cp ∈ issued` without checking `cosigners(cp).size() >= K`, and `cosign` never triggers `publish` (leaving unwitnessed-layer invariants stronger, while omitting §7.3's witness-driven mirroring).
- **One-shot relying party:** `relyServe` / `act` models a single checkpoint decision rather than repeated gating across checkpoints (`ClientState::gate`).
- **`compare` disabled at genesis:** `compare(c)` guards `last(held(c)) != GENESIS`, whereas `ClientState::compare` is allowed at genesis (returning `NothingHeld` while still pinning the mirror and alarming on `MirrorFork`).

## Running

Quint 0.35.0 (`npm i -g @informalsystems/quint@0.35.0`). `quint run` and `quint test` use Quint's
default Rust backend. A long `quint run` trace can overflow Node's stack; if it does, lower
`--max-steps` and raise `--max-samples`, or pass a `--seed`.

```sh
cd spec/quint
quint typecheck log.qnt
for m in log log_k1 log_v2 log_rely; do quint test --main=$m log.qnt; done
quint run --main=log --invariant=inv --max-samples=100000 --max-steps=40 log.qnt
quint run --main=log_v2 --invariant=wit_equivThree --max-samples=1000000 --max-steps=60 log.qnt
```

## Results (Quint 0.35.0, Rust backend)

### Typecheck and tests

| Command | Result |
|---|---|
| `quint typecheck log.qnt` | ok |
| `quint test --main=log log.qnt` | 4 passing: `rollbackTest`, `intermediateVerifiedTest`, `splitTest`, `mirrorForkTest` |
| `quint test --main=log_k1 log.qnt` | 1 passing: `equivNoKeyTest` |
| `quint test --main=log_v2 log.qnt` | 3 passing: `equivThreeTest`, `equivTwoTest`, `stallTest` |
| `quint test --main=log_rely log.qnt` | 3 passing: `actDelayedTest`, `actWithheldTest`, `actForkedTest` |

### Simulation of `inv`

Every test is at most 13 steps long, and the deepest vacuity witnesses below need up to 60 steps
of random simulation, so `inv` is simulated at 40 steps on every instance and at 60 on `log_v2`.

| Command | Result |
|---|---|
| `quint run --main=log --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0xfb14a315e3276428`) |
| `quint run --main=log_k1 --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0x59cc68c9fe71f7eb`) |
| `quint run --main=log_v2 --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0xd9402ac3ca54b6da`) |
| `quint run --main=log_v2 --invariant=inv --max-samples=1000000 --max-steps=60 log.qnt` | no violation (seed `0xe9cd1ecf1228dac8`) |
| `quint run --main=log_rely --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0xac9994886ab789d0`) |

### Vacuity witnesses

Each `wit_*` states that something interesting never happens, so it must be **violated**: the
simulator must find a trace that reaches it. The command is
`quint run --main=<module> --invariant=<witness> --max-samples=<samples> --max-steps=<steps> log.qnt`;
adding `--seed=<seed>` reproduces the violating trace. All 20 are violated.

| Module | Witness | What the trace reaches | Samples | Steps | Seed | Result |
|---|---|---|---|---|---|---|
| `log` | `wit_rollbackSeen` | a client served a rewritten history | 20000 | 30 | `0x3f9baf66bce68722` | violated |
| `log` | `wit_rollbackShorter` | ... a shorter one, and it alarmed | 20000 | 30 | `0xa2744995825d0e86` | violated |
| `log` | `wit_accepted` | a client's view grows | 20000 | 30 | `0xe63230ff9934e608` | violated |
| `log` | `wit_splitChecked` | two checked clients with inconsistent views | 20000 | 30 | `0x13449c68f6194198` | violated |
| `log` | `wit_splitUnmirrored` | ... one view not on the mirror | 20000 | 30 | `0x58cdc764bb9f3564` | violated |
| `log` | `wit_mirrorForked` | a mirrored, consistent client compares with a forked mirror | 20000 | 30 | `0x74a8eae8abbce16b` | violated |
| `log` | `wit_mirrorForkCompared` | a comparison with a forked mirror | 20000 | 30 | `0xc26fc1b9cf3a390a` | violated |
| `log` | `wit_intermediateVerified` | a client verified by a mirrored extension of its checkpoint | 20000 | 30 | `0xf626ad18db6c67f` | violated |
| `log` | `wit_compareAhead` | a comparison while the mirror is behind (no verdict) | 20000 | 30 | `0x5972a9c580eb0b63` | violated |
| `log` | `wit_equivocation` | two inconsistent K-cosigned checkpoints | 20000 | 30 | `0x81ec7b37c4466894` | violated |
| `log` | `wit_equivFewerThanK` | ... with fewer than K compromised | 20000 | 30 | `0x4471a121ff2ea548` | violated |
| `log_k1` | `wit_equivNoneCompromised` | ... with none compromised (2K ≤ N) | 20000 | 30 | `0x51b83c826cedb850` | violated |
| `log_v2` | `wit_equivThree` | three compromised equivocate at 4-of-5 | 1000000 | 60 | `0xdebdc0f07568c78d` | violated |
| `log_v2` | `wit_equivTwoBlocked` | two compromised reach only K and K − 1 | 1000000 | 60 | `0xb1a91754f2fe3f35` | violated |
| `log_v2` | `wit_oneWithheldCosigned` | one withholding, a checkpoint still gathers K | 20000 | 30 | `0xbeda8c5801faecdf` | violated |
| `log_v2` | `wit_twoWithheldStalled` | two withholding, a checkpoint stuck at K − 1 | 20000 | 30 | `0x854bfb3c045633bc` | violated |
| `log_rely` | `wit_actDelayed` | the relying party waited for the mirror, then acted | 20000 | 30 | `0xa9feed6b5c61f7f6` | violated |
| `log_rely` | `wit_relyWaiting` | the relying party holds an unmirrored checkpoint | 20000 | 30 | `0x515af20b8d94bfac` | violated |
| `log_rely` | `wit_relyForkBlocked` | its checkpoint is mirrored, but the mirror is forked: it doesn't act | 20000 | 30 | `0xb5feb86120410856` | violated |
| `log_rely` | `wit_actChain` | it acted with two checkpoints on one chain mirrored | 20000 | 30 | `0xa95b69783c165d52` | violated |

At 20000 samples and 30 steps, `wit_equivThree` and `wit_equivTwoBlocked` weren't reached (each
needs three or two compromised witnesses at the start and eight particular cosignatures); at
1000000 samples, `wit_equivTwoBlocked` was reached at 40 steps and both at 60.

## Follow-up obligations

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

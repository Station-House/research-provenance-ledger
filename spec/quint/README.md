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
| `inv_relyMirrored` | the relying party acts only on a mirrored checkpoint, and not while the mirror is forked |

"v1" is the log without witnesses (sequencer signature, client checks, mirror); "v2" adds the
k-of-n witness cosignatures.

Quint checks these on small instances; `lean/ProvenanceLedger/Log.lean` proves every conjunct
for every reachable state with no bound on the run, the histories, the clients, the mirror or
the witness parameters.

| Module | Witnesses | K | What it is for |
|---|---|---|---|
| `log` | 3 | 2 | the v1 properties (rollback, split view, the mirror) |
| `log_k1` | 2 | 1 | `2K ≤ N`: an equivocation needs no witness key |
| `log_v2` | 5 | 4 | SPEC §7.4's 4-of-5: equivocation needs three keys; one withheld cosignature is tolerated, two stall the log |
| `log_rely` | 1 | 1 | the relying party |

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
| `quint run --main=log --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0xb4a7e4de1490bb47`) |
| `quint run --main=log_k1 --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0xfaf5760bbb6f8c4e`) |
| `quint run --main=log_v2 --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0x1963212adf85c225`) |
| `quint run --main=log_v2 --invariant=inv --max-samples=1000000 --max-steps=60 log.qnt` | no violation (seed `0xe9cd1ecf1228dac8`) |
| `quint run --main=log_rely --invariant=inv --max-samples=100000 --max-steps=40 log.qnt` | no violation (seed `0x29542011030afcc6`) |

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

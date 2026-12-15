# Quint models

Two models: `log.qnt` (below) and `records.qnt` (the append paths and the record reader, O28,
[its own section](#recordsqnt-the-append-paths-and-the-record-reader-spec-20-o28)).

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

## `records.qnt`: the append paths and the record reader (SPEC §20 O28)

`records.qnt` models the sequencer's append paths in RPL mode and how readers classify what they
append: the sequencer's start (the genesis as leaf 0, once), `POST /add-entry` (gated by
`SUBMIT_TOKEN`, refusing the reserved prefixes `rpl-record/`, `rpl-seal-record/` and
`rpl-seal-nudge/`), `POST /add-record` (per-writer bearer tokens; a well-formed `rpl-record/v1`
record of a known kind, naming the authenticated writer, with a kind and a context in that
writer's allowlists), and `POST /seal` and `POST /seal/nudge` (the operator's `SEAL_TOKEN`). An
adversary submits any entry to every route with no token, with `SUBMIT_TOKEN`'s value, and with
every leaked writer token; each configured writer may submit any entry with its own token. Each
leaf carries ghost fields (the route that appended it, the authenticated writer, and whether the
adversary submitted it). Its `inv` has seven conjuncts:

| Conjunct | What it says |
|---|---|
| `inv_genesis` | leaf 0 is the genesis, and only the sequencer's start appends it, at leaf 0 only |
| `inv_sealRoutes` | every seal-record entry was appended by `/seal`, every seal nudge by `/seal/nudge`, and both only for the operator |
| `inv_records` | every `rpl-record/` entry was appended by `/add-record`, for a configured writer, and is a well-formed v1 record of a known kind naming that writer, with an allowlisted kind and context; `/add-record` appends nothing else. `recordOk`'s six conditions are stated one by one, not through `recordOk` (which the guard uses), so weakening the guard's helper breaks this conjunct |
| `inv_leak` | a record the adversary appended names a writer whose token leaked; a record naming an unleaked writer came from that writer |
| `inv_reader` | the reader yields `Record` exactly for `/add-record`'s entries, a log-level class (genesis, seal record, nudge) exactly for leaf 0 and the seal routes' entries, and never an anomaly (a malformed record, an unknown version or kind) |
| `inv_sealScan` | the seal scan reads only `/seal`'s entries; records are never counted and never raise its alarm |
| `inv_submitUnset` | with `SUBMIT_TOKEN` unset, `/add-entry` appends nothing |

`lean/ProvenanceLedger/Records.lean` proves every conjunct for every reachable state, with no
bound on the run and under every configuration (any writers, allowlists, known kinds, leaked
tokens, `SUBMIT_TOKEN` set or not); `lean/ProvenanceLedger/RecordFormat.lean` (O29) proves the
byte-level facts the model's abstraction of an entry rests on.

| Module | `SUBMIT_TOKEN` | Leaked writer token | What it is for |
|---|---|---|---|
| `records_closed` | unset (production) | `platform`, `eve` | production: records, seals and nudges only; a leaked token adds only its own writer's records |
| `records_open` | set (held by the adversary) | `lab`, `eve` | `/add-entry` open: opaque entries, and its refusal of every reserved prefix |

The build knows two kinds, `assessment-commitment/1` and `other-known/1`. Both instances configure
two writers: `platform` (kind `assessment-commitment/1`, context `ctx-a`) and `lab`
(`assessment-commitment/1`, `other-known/1`, and `future-kind/1`, a kind the build doesn't know;
context `ctx-b`). So the kinds allowlist alone refuses `platform`'s `other-known/1` records. `eve`
is not a configured writer (one removed from the configuration, say), yet the model gives it
allowlists (`assessment-commitment/1`, `ctx-a`) and the adversary holds its token, so only the
configured-writer check refuses its records. The adversary may also name `eve` in an entry.

### Assumptions and scope

| Item | How `records.qnt` and `Records.lean` handle it |
|---|---|
| Entries | Abstracted to the byte prefix they start with (`Head`; for `rpl-record/`, its first line: `rpl-record/v1`, another canonical version `rpl-record/v<N>`, read as an unknown version, or anything else, read as malformed), the record fields `/add-record` checks, and whether the whole entry parses (`wf`). That the prefixes are disjoint, that an encoded record has head `RecV1` and parses back, and that byte-level `classify` is the model's `classify` of the abstraction (under any configuration whose build knows exactly `assessment-commitment/1`), is O29 (`RecordFormat.lean`: `startsWith_disjoint`, `encode_prefixes`, `parse_encode`, `classify_abstract`), as is that `isRecordPrefix` of the head is `is_record_entry` on bytes (`isRecordPrefix_headOf`), that `/add-entry`'s byte-level refusal is the model's `reserved` (`entryRoute_iff`), and that what `/add-record` accepts on bytes (it parses, names the authenticated writer, and has a kind and context in that writer's allowlists) passes the model's `recordOk` for that writer, under any such configuration whose allowlists agree with the byte-level ones (`recordRoute_sound`; soundness only, the converse is not proved). |
| Tokens | Bearer tokens are unforgeable: a party presents only the tokens it holds. `SEAL_TOKEN` never leaks (if it did, the seal routes would be the adversary's: out of model). `SUBMIT_TOKEN` is the adversary's whenever set. A route fails closed with its secret unset. **Token values are pairwise distinct (a modelling assumption)**: a credential is a disjoint sum (`NoCred`, `SubmitTok`, `SealTok`, `WriterTok(w)`), so every writer's token, `SUBMIT_TOKEN` and `SEAL_TOKEN` are distinct by construction. The code enforces this in `crates/rpl-log-worker`'s `authenticated_writer` instead: an unset or empty writer secret matches nothing, a value two writers share opens neither, and a writer token equal to `SUBMIT_TOKEN` or `SEAL_TOKEN` is refused. The opaque values and that check are not modelled. |
| Genesis | Leaf 0 is the operator-pinned genesis (§7.8), appended once, before any other entry; readers handle leaf 0 by index. That its bytes verify as the pinned genesis is §7.8's, not modelled here. |
| Seal records and nudges | Built by their routes; their contents (the seal floor, tokens, the one-at-a-time gate, D57, D59, D60) only refuse more requests and are not modelled. The seal scan's validity checks and counting are `rpl-tlog`'s (§7.2); this model shows only which entries it reads. |
| Readers' builds | Readers know the same kinds as the sequencer. A reader on an older build skips a newer kind as `UnknownRecordKind` (forward compatibility). |
| `MAX_LEN`, `MAX_RECORD_LEN` | The instance bound (6 leaves) is dropped in Lean. `MAX_RECORD_LEN` is in O29's `parse`; a valid record encodes to at most 450 bytes (`encode_length`). |
| External-genesis mode | Out of model: there `/add-entry` reserves no prefix and `/seal`, `/seal/nudge` and `/add-record` answer `404` (another tenant's log). |

### Running

```sh
cd spec/quint
quint typecheck records.qnt
for m in records_closed records_open; do quint test --main=$m records.qnt; done
quint run --main=records_closed --invariant=inv --max-samples=1000000 --max-steps=12 records.qnt
quint run --main=records_closed --invariant=wit_leakedRecord --max-samples=20000 --max-steps=12 records.qnt
```

### Results (Quint 0.35.0, Rust backend)

| Command | Result |
|---|---|
| `quint typecheck records.qnt` | ok |
| `quint test --main=records_closed records.qnt` | 21 passing: `productionTest`, `leakTest`, `labOtherKnownKindTest`, and 18 refusals (`leakOtherWriterTest`, `leakForgedWriterTest`, `leakOtherContextTest`, `otherKnownKindTest`, `unconfiguredWriterTest`, `malformedTest`, `otherVersionTest`, `badVersionTest`, `unknownKindTest`, `malformedKindTest`, `recordRouteSealTest`, `submitUnsetTest`, `writerTokSealTest`, `writerTokNudgeTest`, `sealTokRecordTest`, `noCredSealTest`, `startOnceTest`, `genesisFirstTest`) |
| `quint test --main=records_open records.qnt` | 10 passing: `opaqueTest`, and 9 refusals (`addEntryRecordTest`, `addEntryOtherVersionTest`, `addEntryBadVersionTest`, `addEntrySealTest`, `addEntryNudgeTest`, `submitRecordTest`, `submitSealTest`, `writerTokEntryTest`, `noCredEntryTest`) |
| `quint run --main=records_closed --invariant=inv --max-samples=1000000 --max-steps=12 records.qnt` | no violation (seed `0x6f3ae9d6a323a6a4`) |
| `quint run --main=records_open --invariant=inv --max-samples=1000000 --max-steps=12 records.qnt` | no violation (seed `0x430bf1a3c679626f`) |

Every action appends one leaf, so a trace reaches the 6-leaf bound (`MAX_LEN`) in 6 steps; 12 is
a margin. Each refusal test ends in `.fail()`, which fails when the action is enabled
(checked by changing `genesisFirstTest` to start the log first: the test then fails).

**Vacuity witnesses** (each must be violated; `--max-samples=20000 --max-steps=12`, `--seed` to
replay). All fourteen are violated, and CI (`.github/workflows/quint.yml`) replays all fourteen
on these seeds; `wit_opaque` and `wit_genesisLookalike` hold in `records_closed`, as
`inv_submitUnset` requires (nothing passes `/add-entry` there).

| Module | Witness | What the trace reaches | Seed | Result |
|---|---|---|---|---|
| `records_closed` | `wit_record` | a record, read as one | `0x4efca37614800b2f` | violated |
| `records_closed` | `wit_leakedRecord` | the adversary appends a record with the leaked token | `0x3c571c6f42910211` | violated |
| `records_closed` | `wit_twoWriters` | records of both writers | `0x5c512404a689996c` | violated |
| `records_closed` | `wit_seal` | a seal record | `0xa3895c27616c954f` | violated |
| `records_closed` | `wit_nudge` | a seal nudge | `0x132ae088a4998f0b` | violated |
| `records_closed` | `wit_sealAfterRecord` | the seal scan passes over a record to a seal record | `0x22dbb2bc2c195057` | violated |
| `records_open` | `wit_record` | a record | `0x812248e7da588056` | violated |
| `records_open` | `wit_leakedRecord` | the adversary appends a record with the leaked token | `0xb2f790008767238f` | violated |
| `records_open` | `wit_twoWriters` | records of both writers | `0x6028939acdd0b545` | violated |
| `records_open` | `wit_seal` | a seal record | `0xd64217beaba42b9e` | violated |
| `records_open` | `wit_nudge` | a seal nudge | `0x441593bd0a4a678a` | violated |
| `records_open` | `wit_sealAfterRecord` | the seal scan passes over a record | `0xca13cfd6859c8dfe` | violated |
| `records_open` | `wit_opaque` | an opaque entry through `/add-entry` | `0xe101757b5d11b86d` | violated |
| `records_open` | `wit_genesisLookalike` | an entry past leaf 0 starting with a genesis format byte, read as `Other` | `0xb1d59f34389b39de` | violated |
| `records_closed` | `wit_opaque`, `wit_genesisLookalike` | (unreachable with `SUBMIT_TOKEN` unset) | | not violated, as required |

**Seeded faults.** Each guard is needed: removing it from a copy of the model makes
`quint run --invariant=inv --max-samples=100000 --max-steps=12` find a violation. `/add-entry`
without the prefix refusal, refusing only `rpl-record/`, or with `rpl-record/` not reserved
(`records_open`); `/add-entry` without the `SUBMIT_TOKEN` gate (`SUBMIT_SET` and
`c == SubmitTok`); `/seal` without the `SEAL_TOKEN` gate; `/seal/nudge` without the `SEAL_TOKEN`
gate; the start without its empty-log guard; `/add-record` on an unstarted log, without the
configured-writer check (`WRITERS.contains`), without the writer check (`e.writer == w`),
authenticating the entry's claimed writer instead of the token's, without the well-formedness
check, without the known-kind check, without the head check, without the kinds allowlist
(`allowedKinds`), or without the contexts allowlist (`allowedContexts`) (`records_closed`); and a
malformed first line not counted as `rpl-record/` (`records_open`): 17 faults, 17 violations.
(Before `inv_records` stated `recordOk`'s conditions one by one and the model had `other-known/1`
and `eve`, dropping `allowedKinds`, `allowedContexts` or `WRITERS.contains` broke no conjunct.)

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

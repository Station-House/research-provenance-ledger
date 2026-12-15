# Lean proofs

Lean 4 (`lean-toolchain`), core and `Std` only (no Mathlib).

```sh
cd lean
lake build --wfail
lake env lean AxiomCheck.lean   # every theorem: propext and Quot.sound only
```

| Module | What it is |
|---|---|
| `ProvenanceLedger/Log.lean` | The transparency log's model (`spec/quint/log.qnt`): its seven invariants, proved for every reachable state with no bound. A checkpoint's root is idealised as its history, so a consistency proof is `prefixOf`. |
| `ProvenanceLedger/Merkle.lean` | The Merkle bridge: the real proofs give that `prefixOf`. |
| `ProvenanceLedger/Time.lean` | O23. Per attester (`O23_ckpt`, `O23_late`): a seal of `m ≥ k` attestations from distinct attesters, at most `f` of them faulty, has `T_ckpt` (the lower middle of its sorted times; `tCkpt_eq_lowerMedian` shows it is what `rpl_tlog::time::lower_median` computes) between the minimum and maximum honest times when `2·f < k`, and `T_late` no earlier than an honest time when `f < k`. Per attestation (`ckpt_between_honest`, `late_after_honest`) the same with `2·faulty < m` and `faulty < m`; `ckpt_tight`: at `2·faulty = m` one backdated attester puts `T_ckpt` below every honest time. Clock skew and whole-second truncation are composed outside (SPEC §6 A-clock, §7.2). |
| `ProvenanceLedger/Witness/Log.lean`, `ProvenanceLedger/Witness/Merkle.lean` | For every theorem with hypotheses, a satisfying instance (`wit`) and a counterexample for each dropped hypothesis (`drop_`, built with `weaken%`). |
| `ProvenanceLedger/Witness/Time.lean` | The same for O23's four results (`O23_ckpt`, `O23_late`, `ckpt_between_honest`, `late_after_honest`; not the sorting and counting helpers): each `wit` applies the theorem to a seal with a faulty attester, and each `drop_` uses a nonempty seal at the boundary, `O23_ckpt.drop_hdup` showing one faulty attester counted twice breaks `T_ckpt`. |
| `ProvenanceLedger/Records.lean` | O28, the append paths in RPL mode (`spec/quint/records.qnt`): its seven invariants, proved for every reachable state under every configuration (writers, allowlists, known kinds, leaked tokens, `SUBMIT_TOKEN` set or not), with no bound. A leaf's class is fixed by the route that appended it (`readAt_eq`): only `/seal` appends seal records and only `/seal/nudge` nudges, for the operator only; every `rpl-record/` entry was appended by `/add-record` for the writer whose token authenticated it, within its allowlists; a leaked token adds only its own writer's records; the reader never yields a record for a log-level entry and never meets an anomaly; the seal scan reads only `/seal`'s entries; with `SUBMIT_TOKEN` unset `/add-entry` appends nothing. |
| `ProvenanceLedger/RecordFormat.lean` | O29, the `rpl-record/v1` encoding over bytes (`List UInt8`), kind `assessment-commitment/1`: canonicity (`parse_canonical`), round trip (`parse_encode`), a valid record's encoding being no other record's (`encode_injective`, from its one validity hypothesis); the three prefixes pairwise non-prefixes, no entry starting with two (`startsWith_disjoint`), an encoded record starting with `rpl-record/v1\n` and neither seal prefix nor a genesis format byte (`encode_prefixes`); `classify` yields `record r` exactly when `parse` gives `r` (`classify_record_iff`); and the bridge to `Records.lean`, where an entry's abstraction (`abstractOf`) carries its head, its kind, and the writer and context of the record it parses as: under every configuration whose build knows exactly `assessment-commitment/1`, byte-level `classify` is the model's `classify` of the abstraction (`classify_abstract`); the model's `isRecordPrefix` of the head is `is_record_entry` (`isRecordPrefix_headOf`); `/add-entry`'s byte-level refusal is the model's `reserved` (`entryRoute_iff`); and what `/add-record`'s byte-level check accepts (it parses, names the authenticated writer, and has a kind and a context in that writer's byte-level allowlists) passes the model's `recordOk` for that writer, under every such configuration whose allowlists agree with the byte-level ones (`recordRoute_sound`; one direction: the converse is not proved). The format's example entry is checked by the kernel (`example_parse`, `example_encode`). |
| `ProvenanceLedger/Witness/Records.lean`, `ProvenanceLedger/Witness/RecordFormat.lean` | `wit` and `drop_` for every theorem with hypotheses (the bounded `∀ p ∈ […]` of `prefixes_not_genesis`, decided outright, aside); `records.qnt`'s `run` tests replayed (the refusals on `Enabled`); the grammar's refusals kernel-checked on the example entry with one defect each (two spaces, uppercase hex, leading zeros, `\r`, a missing final newline, trailing bytes, reordered, duplicate and missing lines, a non-ASCII byte, an empty value, the length bounds, another tier, a first line that isn't a canonical version line such as `rpl-record/v1\r` or `rpl-record/v01`), and a hypothetical prefix `rpl-seal` breaking the prefixes' disjointness. |
| `RecordVectors.lean` | `lake exe record-vectors --check <file>`: `rpl-tlog`'s record vectors (`record-v1.txt`) checked against the Lean record encoding; `--check-classify <file>`: `rpl-tlog`'s classification vectors (`record-classify-v1.txt`), refused bytes included, checked against the Lean `classify`. |
| `MerkleVectors.lean` | `lake exe merkle-vectors`: the conformance vectors the Rust tests check `tlog_core` against. |

## The Merkle bridge (SPEC §20 O27)

`ProvenanceLedger/Merkle.lean` ports the verifiers that `crates/rpl-tlog` calls in Cloudflare
Azul's `tlog_core` (the revision the workspace `Cargo.toml` pins), keeping their loops and bit
tests:

- `verify_consistency_proof`, which runs `verify_subtree_consistency_proof` over the subtree
  `[0, m)` (RFC 9162 §2.1.4.2, as generalised in draft-davidben-tls-merkle-tree-certs-06
  §4.3.2);
- `verify_inclusion_proof`, which runs `evaluate_subtree_inclusion_proof` over `[0, n)`
  (RFC 9162 §2.1.3.2, as generalised in draft-ietf-plants-merkle-tree-certs-03 §4.3.2);

with RFC 6962 §2.1's tree hash `MTH`, audit path `PATH` and consistency proof `PROOF`, Azul's
`consistency_proof` convention for `m = 0`, and `crates/rpl-tlog`'s origin check and
`size = 0 ⇒ root = EMPTY_HASH`. The module doc lists where the Lean differs from the Rust, and
why.

Over any hash model whose leaf and node hashes are injective, it proves:

- **consistency soundness**: an accepted proof for `(m, MTH Dm)` against `(n, MTH Dn)`, with
  `m = |Dm|` and `n = |Dn|`, gives `Dm = Dn.take m`;
- **consistency completeness**: Azul's `consistency_proof` (the empty proof for `m = 0`,
  `PROOF(m, Dn)` otherwise) is accepted for every `m ≤ n`, and RFC 6962's `PROOF(m, Dn)` for
  every `0 < m ≤ n`;
- **inclusion soundness and completeness**: an accepted proof of `(i, leaf d)` against
  `(n, MTH Dn)` gives `Dn[i] = d`, and `PATH(i, Dn)` is accepted;
- **the bridge**: for checkpoints whose size is their history's length and whose root is its
  `MTH`, some proof from `a` to `b` is accepted iff the log model's `prefixOf a b`; on signed
  heads with origins, iff the same origin and `prefixOf`;
- **arbitrary signed heads** (O27 (2)), whose roots need not be the tree hash of any history:
  `Extends` (what `verify_extends` checks) is reflexive on well-formed heads, transitive, and
  satisfies `prefix_chain`, and an index binds one entry, within a head and along `Extends`.

What the hash assumptions buy: (a) leaf and node injectivity suffice whenever the sizes are bound
to histories (`Wf`), and on arbitrary heads; (b) RFC 6962's domain separation (a leaf never
hashes as a node, `CollisionFree`) makes a root determine its history, size included
(`mth_inj`), so the old checkpoint of the bridge need not be `Wf`, and it is what protects wire
checkpoints from leaf/node aliasing (`ProvenanceLedger/Witness/Merkle.lean` shows, without it, a
one-entry head opening a synthetic entry); (c) `Wf` on the new checkpoint stays, because the
model's `Cp` pairs a size with an arbitrary history.

## Conformance of the Rust to the model

`ProvenanceLedger/Witness/Merkle.lean` runs the Lean verifiers (`#guard`) against the Lean proof
builders over every pair of histories in `{0, 1}^n` for `n ≤ 8`. The Rust is checked against the
Lean model by `crates/rpl-tlog/tests/merkle_vectors.rs`: `lake exe merkle-vectors` writes
`crates/rpl-tlog/tests/vectors/merkle.txt` from the Lean port (honest proofs over every pair of
histories in `{0, 1}^n`, `n ≤ 4`; the proof builders over `{0, 1}^n`, `n ≤ 6`; truncated,
extended, reordered and corrupted proofs, wrong tree sizes, out-of-range indexes), and the test
checks that `tlog_core`'s verifiers, `rpl-tlog`'s `verify_extends` and `tlog_core`'s proof
builders, on SHA-256, agree with every vector. CI checks the vectors are up to date with the
model:

```sh
cd lean
lake exe merkle-vectors --check ../crates/rpl-tlog/tests/vectors/merkle.txt
```

The record encoding has its own check: `lake exe record-vectors --check
../crates/rpl-tlog/tests/vectors/record-v1.txt` (`RecordVectors.lean`) reads the vectors
`rpl-tlog` writes (`tests/v0_7_0.rs`, `record_test_vectors`) and checks, for each, that its
fields are a valid record, its entry bytes are the Lean `encode` of them, and the Lean `parse` and
`classify` give back the record (it also checks that each vector has exactly its six keys and a
32-byte leaf hash; the hash's value is the Rust test's). `lake exe record-vectors
--check-classify ../crates/rpl-tlog/tests/vectors/record-classify-v1.txt` checks `rpl-tlog`'s
classification vectors, written from the Rust `classify`, refused bytes included: for each entry
the Lean `classify` gives the vector's class (`record`, `unknown-version`, `unknown-kind`,
`malformed`, `seal-record`, `seal-nudge` or `other`), and a `record` entry parses and re-encodes
to itself. And
`Witness/RecordFormat.lean`'s `rust_classification_table` checks the Lean `classify` against every
case of `rpl-tlog`'s classification tests (`every_refusal`'s version, kind and whole-entry cases,
`classification`), including `RecordError::MalformedVersion`'s.

The SHA-256 encoding itself (`record_hash`, `node_hash`, `EMPTY_HASH`) is outside the model;
`tlog_core`'s own tests check it, among them its Merkle Tree Certificates subtree test vectors.

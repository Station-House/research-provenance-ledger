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
| `ProvenanceLedger/Witness/*.lean` | For every theorem with hypotheses, a satisfying instance (`wit`) and a counterexample for each dropped hypothesis (`drop_`, built with `weaken%`). |

## The Merkle bridge

`Merkle.lean` ports the verifiers that `crates/rpl-tlog` calls in Cloudflare Azul's `tlog_core`
(the revision the workspace `Cargo.toml` pins), keeping their loops and bit tests:

- `verify_consistency_proof`, which runs `verify_subtree_consistency_proof` over the subtree
  `[0, m)` (RFC 9162 §2.1.4.2, as generalised in draft-ietf-plants-merkle-tree-certs §4.3.2);
- `verify_inclusion_proof`, which runs `evaluate_subtree_inclusion_proof` over `[0, n)`
  (RFC 9162 §2.1.3.2);

with RFC 6962 §2.1's tree hash `MTH`, audit path `PATH` and consistency proof `PROOF`, and Azul's
`consistency_proof` convention for `m = 0`. The module doc lists where the Lean differs from the
Rust, and why.

Over any hash model whose leaf and node hashes are injective (what SPEC §6's A-hash gives), it
proves:

- **consistency soundness**: an accepted proof for `(m, MTH Dm)` against `(n, MTH Dn)`, with
  `m = |Dm|` and `n = |Dn|`, gives `Dm = Dn.take m`;
- **consistency completeness**: `PROOF(m, Dn)` is accepted for every `m ≤ n`;
- **inclusion soundness and completeness**: an accepted proof of `(i, leaf d)` against
  `(n, MTH Dn)` gives `Dn[i] = d`, and `PATH(i, Dn)` is accepted;
- **the bridge**: for checkpoints whose size is their history's length and whose root is its
  `MTH`, some proof from `a` to `b` is accepted iff the log model's `prefixOf a b`.

The theorems need only injectivity: the verifier is given both tree sizes, which fix the trees'
shapes. RFC 6962's domain separation (a leaf never hashes as a node) is what binds a root to its
size; `Witness/Merkle.lean` shows a checkpoint whose size is not its history's length passing in
an injective model without it.

`Witness/Merkle.lean` also runs the ported verifiers (`#guard`) on the free hash model over every
pair of histories in `{0, 1}^n` for `n ≤ 8`, every `m ≤ n` and every `i < n`.

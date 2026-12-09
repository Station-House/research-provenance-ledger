# Research Provenance Ledger

A public, append-only, witnessed **transparency log** of research process facts for open DI (digital intelligence) research:
- what was planned and what ran;
- what it consumed and what it produced;
- what it was built from, and what supports or refutes what.

It is modelled on Certificate Transparency, not on a blockchain.

The ledger guarantees **process integrity**: nobody, the operator included, can forge process facts after the fact, and defection becomes either detectable or self-disclosing. It also specifies **attested evaluation**, so held-out benchmark tests can't be leaked, even by the people who run the hardware.

## Status

**Specification v0.3.1, frozen (tag `spec-v0.3.1`).** It went through three cross-model review rounds (`docs/reviews/`). Formal models are next; nothing is implemented yet. The log model (Quint) and its unbounded Lean proofs are in [`spec/quint/`](spec/quint/) and [`lean/`](lean/).

| Document | What it is |
|---|---|
| [`SPEC.md`](SPEC.md) | The design specification: goals, threat model, guarantees and assumptions, log substrate, research ontology, disclosure rules, attested evaluation, the first tenant (FormalVerificationBench), formal obligations, parameters |
| [`docs/brainstorm.html`](docs/brainstorm.html) | The living design brainstorm, with decision history and an interactive lineage and taint demo. Open it in a browser |

## Plan

Specification → cross-model review → freeze → formal models (Quint, then Lean 4) → Rust implementation.

Every invariant and theorem gets falsifiable vacuity witnesses.

## License

- **Code** (formal models, tools and implementation, as they're added): [Apache License 2.0](LICENSE).
- **Specification and documentation** (`SPEC.md`, `docs/`): [Creative Commons Attribution 4.0](LICENSE-docs).

Copyright 2026 The Research Provenance Ledger Authors.

---

Built by [Stationhouse](https://stationhouse.ai), an open-source AI lab.

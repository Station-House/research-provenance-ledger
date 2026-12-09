# Research Provenance Ledger

A public, append-only, witnessed **transparency log** of research process facts for open DI (digital intelligence) research:
- what was planned and what ran;
- what it consumed and what it produced;
- what it was built from, and what supports or refutes what.

It is modelled on Certificate Transparency, not on a blockchain.

The ledger guarantees **process integrity**: nobody, the operator included, can forge process facts after the fact, and defection becomes either detectable or self-disclosing. It also specifies **attested evaluation**, so held-out benchmark tests can't be leaked, even by the people who run the hardware.

## Status

**Specification v0.3.1, frozen (tag `spec-v0.3.1`).** It went through three cross-model review rounds (`docs/reviews/`).

**Implementation:** [`crates/rpl-tlog`](crates/rpl-tlog) is the verifier library for the log (checkpoints, k-of-n witness cosignatures, the client's rollback, split-view and mirror checks, the relying party's gate, receipts), built on Cloudflare's [Azul](https://github.com/cloudflare/azul) C2SP crates. Its API skeleton is tagged `tlog-api-v0.1.0`; the parts marked `todo!()` (tile reading, receipt signatures) come next, with the sequencer. The formal models (Quint, then Lean) come next to it.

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

# Research Provenance Ledger

A public, append-only, witnessed **transparency log** of research process facts for open DI (digital intelligence) research:
- what was planned and what ran;
- what it consumed and what it produced;
- what it was built from, and what supports or refutes what.

It is modelled on Certificate Transparency, not on a blockchain.

The ledger guarantees **process integrity**: nobody, the operator included, can forge process facts after the fact, and defection becomes either detectable or self-disclosing. It also specifies **attested evaluation**, so held-out benchmark tests can't be leaked, even by the people who run the hardware.

## Status

**Specification v0.3.1, frozen (tag `spec-v0.3.1`).** It went through three cross-model review rounds (`docs/reviews/`).

**Formal models:** the transparency log's model (Quint, [`spec/quint/log.qnt`](spec/quint/log.qnt)) and its unbounded Lean proofs ([`lean/`](lean/), stdlib only: rollback and split-view detection, mirror forks, k-of-n equivocation, stall, no false alarm, and the relying party's mirror rule). The models of the ledger's own records (runs, lineage, custody, disclosure) come next.

**Implementation:** [`crates/rpl-tlog`](crates/rpl-tlog) is the verifier library for the log (the genesis entry, composite log signatures, checkpoints, k-of-n witness cosignatures, the client's rollback, split-view and mirror checks, the relying party's gate, receipts, and `tlog-tiles` reading), built on Cloudflare's [Azul](https://github.com/cloudflare/azul) C2SP crates, following the log model action for action. It is at v0.7.0: the log signs with the post-quantum composite key (through `rpl-sig`) in C2SP signed notes, bound to a genesis entry (format 3; format 2 still decodes) that pins the log's keys and policies; witnesses cosign with C2SP `subtree/v1` (ML-DSA-44), and Ed25519 counts for nothing; timestamp authorities carry one to four pins (D56), of the CAs that issue their signing certificates (format 3; format 2 pinned the signing certificates); `T_ckpt` is the median attestation time, and overdue receipts are judged on it (D54); receipts are signed once per sequencing batch, and travel as `rpl-entry-receipt/v1` wire receipts; in the timestamp-authority phase a seal's time comes only from its seal record, one log entry holding the seal's checkpoint and its RFC 3161 tokens under a kind-3 log signature (D57), and a seal scan can resume from its own saved progress, reading only the new entries, exactly as strictly as a scan from leaf 0; and **records** (`rpl-record/v1`, normative in `crates/rpl-tlog/src/record.rs`), the first entries with a meaning readers agree on, appended only through the sequencer's validated `POST /add-record` by a configured writer, with their first kind, `assessment-commitment/1` (a platform's salted commitment to a blinded incident assessment; the writer contract is [`docs/RECORDS.md`](docs/RECORDS.md)), and the rules by which a reader classifies every entry ([`CHANGELOG`](crates/rpl-tlog/CHANGELOG.md)). [`crates/rpl-log-worker`](crates/rpl-log-worker) is the sequencer, a Cloudflare Worker on Azul's generic log Durable Objects, **in production since 2026-12-11 at `https://rpl.stationhouse.ai`** (origin `rpl.stationhouse.ai/log`; [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md)), which also appends seal records on the operator's `POST /seal`; [`crates/rpl-publisher`](crates/rpl-publisher) is the seal publisher's host-agnostic core and native CLI (it takes a seal every `P_seal`, verifies that its record counts, and mirrors the checkpoint), and [`crates/rpl-publisher-worker`](crates/rpl-publisher-worker) runs it as a Cloudflare Cron Trigger Worker that mirrors each seal to a GitHub repository in one atomic commit ([`Station-House/rpl-checkpoints`](https://github.com/Station-House/rpl-checkpoints)), also in production; [`crates/rpl-alert-worker`](crates/rpl-alert-worker) is the alerting Tail Worker for both, which forwards their alerts to Slack, with an independent freshness check outside Cloudflare in [`tools/rpl-freshness`](tools/rpl-freshness) ([`docs/ALERTING.md`](docs/ALERTING.md)); and [`crates/rpl-ops`](crates/rpl-ops) is the operator CLI (key generation, genesis construction, dev setup). [`crates/rpl-sig`](crates/rpl-sig) is the composite post-quantum signature primitive (ML-DSA-87 together with SLH-DSA, both of which must verify).

[`crates/rpl-verify`](crates/rpl-verify) is the relying party's verifier: `rpl-verify assessments` checks that each revealed incident assessment's commitment (an `assessment-commitment/1` record) was in a sealed, mirrored log before the reveal, on attested time, with `check-mirror`'s whole verification underneath.

[`crates/rpl-tsa`](crates/rpl-tsa) (v0.1.2) verifies RFC 3161 timestamp tokens for the timestamp-authority phase: authorities pinned by the SHA-256 of their issuing CAs' certificates, the CA carried in the token and directly issuing its signing certificate, or of their signing certificates (up to four each), RSA-3072+ or P-384 only (D51), one attestation per authority name, `genTime` floored to whole seconds. `rpl-tlog`'s genesis authorities implement its `PinnedAuthority`, and `rpl-tlog`'s seal records (D57) count a seal's logged tokens through it.

| Document | What it is |
|---|---|
| [`SPEC.md`](SPEC.md) | The design specification: goals, threat model, guarantees and assumptions, log substrate, research ontology, disclosure rules, attested evaluation, the first tenant (FormalVerificationBench), formal obligations, parameters |
| [`docs/brainstorm.html`](docs/brainstorm.html) | The living design brainstorm, with decision history and an interactive lineage and taint demo. Open it in a browser |
| [`docs/DEPLOY.md`](docs/DEPLOY.md) | The operator's runbook for the first deployment (D61): the sequencer and seal publisher Workers on staging, then production, with every configuration value justified |
| [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) | The record of what is deployed: each environment, the commit it runs, its genesis pin, its first seal, and the deviations from the runbook decided on the way |

## Plan

Specification → cross-model review → freeze → formal models (Quint, then Lean 4) → Rust implementation.

Every invariant and theorem gets falsifiable vacuity witnesses.

## License

- **Code** (formal models, tools and implementation, as they're added): [Apache License 2.0](LICENSE).
- **Specification and documentation** (`SPEC.md`, `docs/`): [Creative Commons Attribution 4.0](LICENSE-docs).

Copyright 2026 The Research Provenance Ledger Authors.

---

Built by [Stationhouse](https://stationhouse.ai), an open-source AI lab.

# Changelog

## 0.3.0 (2026-12-09)

Post-quantum log signatures bound to a genesis entry, `subtree/v1` witnesses, and per-batch
receipts (SPEC v0.3.2, D51). The construction is shared with a consensus engine that depends on
this crate. Notes, receipts and policies from v0.2.x don't verify under v0.3.0, by design.

### Unchanged

`ClientState` (and `ClientSnapshot`, `Alarm`, `ServeOutcome`, `CompareVerdict`, `Gate`,
`MissingProof`, `CompareError`), `Checkpoint` and `verify_extends`, `ConsistencyProofs` and
`ProofCache`, `tiles`, `time::committed_before`, `memlog`, `mirror` and `api` keep their
signatures.

### Breaking changes from v0.2.1

- **Minimum Rust 1.88** (was stated as 1.85, but `client` already used let chains, which need
  1.88). `rpl-tlog` now depends on `rpl-sig` (path dependency, re-exported as `rpl_tlog::rpl_sig`).
- **Log signatures are composite** (`rpl-sig`, code 1 = ML-DSA-87 + SLH-DSA-SHA2-128s; codes 2
  and 3 only if the policy lists such a key), carried in C2SP signed notes under signature type
  `0xff` with identifier `stationhouse.ai/rpl/composite-v1/<code>`, and bound by a `LogBinding`
  (context prefix, key-ID domain, origin, genesis pin; [`composite`](src/composite.rs)). RPL's
  binding is `LogBinding::rpl`: prefix `stationhouse/rpl/1/`, key-ID domain
  `stationhouse/rpl-key/1`. Ed25519 log keys are no longer accepted.
- **Witnesses count only with C2SP `subtree/v1` (ML-DSA-44) cosignatures.** Ed25519
  `cosignature/v1` cosignatures count for nothing: neither toward `k` nor toward any time.
- **`WitnessPolicy::new` and `WitnessPolicy::from_vkeys` are removed.** Verifier-key strings
  can't carry the binding, and arbitrary `NoteVerifier`s would let Ed25519 back in. The
  constructors are `WitnessPolicy::from_genesis(&Genesis)` (RPL) and `WitnessPolicy::from_parts`
  (any log, whatever its leaf 0: the caller supplies the `LogBinding`, including the genesis pin
  it computed, and the keys, witnesses, authorities and phase); `from_genesis` is a thin wrapper
  over `from_parts` with RPL's binding.
- **`WitnessError`:** `UntimedCosignature` is removed (every counted cosignature is timed);
  `UnsupportedWitnessAlgorithm(name)` is added, for a genesis that lists the reserved composite
  witness cosignature.
- **`WitnessPolicy::open` classes lines differently.** A line under a listed name (the origin or
  a witness name) but an unlisted key, which v0.2 skipped silently, is now reported in
  `CosignedCheckpoint::ignored_signers`; this is where Ed25519 log signatures and
  `cosignature/v1` lines land. `invalid_signers` still lists listed keys whose line failed.
- **Receipts are per batch.** `rpl-receipt/v1` is replaced by `rpl-receipt-batch/v1`, signed
  once per sequencing batch over the RFC 6962 root of the batch's leaf hashes (kind 2).
  - `Receipt` is now the opened, verified per-entry receipt: its fields are private (accessors
    `batch`, `origin`, `genesis_pin`, `leaf_index`, `entry_hash`, `proof`, `batch_note`,
    `sequenced_at`, `merge_deadline`), and only
    `Receipt::open(batch_note, index, entry_hash, proof, policy)` makes one.
  - `Receipt::sign` and `Receipt::to_text` are removed; `ReceiptBatch::sign(&LogSigner)` and
    `ReceiptBatch::to_text` replace them.
  - `Receipt` no longer implements `serde`'s traits; `ReceiptBatch` does (with the `serde`
    feature).
  - `ReceiptError::MalformedReceipt` is renamed `MalformedBatch`; `Sign`, `NotInBatch` and
    `InvalidProof` are added.
  - `receipt_status` takes the new `Receipt`, with the same semantics, and also returns
    `Pending` for a checkpoint opened under another genesis (another log).
- **`api`:** the `add-entry` response is the entry's receipt once its batch is signed (the
  response body's encoding comes with the sequencer).

### Added

- `genesis`: `Genesis` (entry 0 of every RPL log) with a strict canonical encoding (`to_bytes`,
  `from_bytes`, format 1), `pin()` (`record_hash` of the encoding), validation (`2k > n`,
  `3 ≤ k_tsa ≤ m`, distinct names, key lengths, one-entry size, and phase consistency: the
  timestamp-authority phase needs authorities, the witnessed phase needs `k ≥ 1`, and an RPL
  genesis can't be unattested), `is_entry_zero_of`; and `GenesisParams`, `GenesisWitness`,
  `WitnessAlg` (`SubtreeV1MlDsa44`, reserved `Composite`), `TimestampAuthority`,
  `BootstrapPhase` (`TimestampAuthority`, `Witnessed`, and `Unattested` for `from_parts` only:
  `k = 0`, no authorities), `GenesisError`.
- `composite`: `LogBinding` (`new(ctx_prefix, key_id_domain, origin, genesis_pin)`, `rpl`,
  `context`, `key_id`; `ctx` must fit in 255 bytes); `key_id`, `rpl_key_id`, `signed_message`,
  `context`, `note_identifier`, `note_signature_type`, `note_key_id`, `encode_vkey`,
  `parse_vkey`; `RPL_CONTEXT_PREFIX`, `RPL_KEY_ID_DOMAIN`; `SignatureKind`;
  `CompositeNoteVerifier` (a `signed_note::NoteVerifier`, under a `LogBinding`); `LogSigner`
  (`new` for a genesis, `with_binding` for any binding; `sign_body`, `sign_line`,
  `sign_checkpoint`, `verifier`, and `note_signer`, a `signed_note::NoteSigner`);
  `CompositeError`.
- `WitnessPolicy::from_parts`, `binding`, `genesis_pin`, `bootstrap`; `WitnessError::Binding`.
- `CosignedCheckpoint::genesis_pin`, `log_algorithms`, `witness_algorithms`,
  `ignored_signers`.
- `receipt`: `ReceiptBatch` (`to_text`, `from_text`, `sign`, `open`, `check_terms`), `BatchTree`
  (the batch root and per-entry inclusion proofs from a list of leaf hashes),
  `RECEIPT_BATCH_VERSION`.
- Test vectors: `tests/vectors/composite-v1.txt` (RPL's binding with codes 1 and 3, kinds 1
  and 2; and code 1, kind 1 under the binding of a consensus engine that depends on this crate,
  prefix `stationhouse/engine-tlog/1/`, key-ID domain `stationhouse/key/1`) and
  `tests/vectors/genesis-v1.txt`.

### Not yet implemented

RFC 3161 timestamp-authority verification (the genesis pins the authorities only), the median
`T_ckpt`, the composite witness cosignature (reserved), and parameter changes after genesis
(`ParamChange`, SPEC §7.5).

## 0.2.1

Tile reading (`tiles`) implemented; no signature changed from the v0.2.0 API.

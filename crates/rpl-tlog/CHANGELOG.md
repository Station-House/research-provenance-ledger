# Changelog

## 0.7.0 (2026-12-14)

**Additive: records** (`rpl-record/v1`), the first entries with a meaning readers agree on, and
the rules by which a reader classifies every entry. No existing type, function or format
changes. The minor version because the crate's version is part of a saved seal scan's verifier
line (`scan_state_verifier()`: now `rpl-tlog/0.7.0 rpl-tsa/0.1.2`), so a scan state saved by
0.6.0 isn't resumed by 0.7.0: the scan starts from leaf 0 instead, as for any verifier change.

### Added

- Module `record`, normative for the format (its documentation): the envelope (`rpl-record/v1`,
  `kind`, `tier`, `writer`, `context`) common to every record kind, and the first kind,
  `assessment-commitment/1` (tier `platform-recorded`; `incident`, `commitment-version 1`, and a
  32-byte `commitment` as 64 lowercase hex digits): a platform's salted SHA-256 commitment to one
  blinded incident assessment, appended at submission, so that after the reveal anyone can check
  the assessment was fixed before it. ASCII only, every line ending with `\n`, one encoding per
  record (`Record::from_bytes` is strict and canonical: `parse(b) = Ok(r)` implies
  `r.to_bytes() == b`), at most `MAX_RECORD_LEN` = 1024 bytes (the longest record of this kind is
  450).
- `RECORD_PREFIX` (`rpl-record/`), `RECORD_MAGIC`, `MAX_RECORD_LEN`,
  `ASSESSMENT_COMMITMENT_KIND`, `ASSESSMENT_COMMITMENT_VERSION`, `KNOWN_KINDS` and the field
  limits; `is_record_entry`; `Tier` (`self-reported`, `platform-recorded`, `replicated`, SPEC
  D68, ordered ascending; `as_str`, `FromStr`, `Display`); `AssessmentCommitment` (`new`,
  accessors, `to_bytes`, `leaf_hash`); `Record` (`#[non_exhaustive]`: `from_bytes`, `to_bytes`,
  `leaf_hash`, `kind`, `tier`, `writer`, `context`); `RecordError` (`#[non_exhaustive]`; its
  messages name fields, never a value from the entry other than an unknown kind); the grammars
  `valid_kind`, `valid_writer`, `valid_context` and `valid_incident`.
- `classify(entry)` and `EntryClass` (`#[non_exhaustive]`, so later versions can add classes): for
  every entry but leaf 0 (the genesis, identified by its index), `SealRecord` (`rpl-seal-record/`),
  `SealNudge` (`rpl-seal-nudge/`), `Record`, `UnknownRecordVersion` and `UnknownRecordKind`
  (skipped, for forward compatibility: `UnknownRecordVersion` only for a first line exactly
  `rpl-record/v<N>\n`, `<N>` a decimal `[1-9][0-9]{0,8}` other than 1, and `UnknownRecordKind` only
  for a `v1` entry with a well-formed `kind` line naming an unknown kind; any other first line, such
  as `rpl-record/v1\r\n`, `rpl-record/v01\n` or no newline, is `RecordError::MalformedVersion`, and
  so `MalformedRecord`, as is a malformed `kind` line), `MalformedRecord` (an anomaly to report:
  only the sequencer's validated route appends records) and `Other` (opaque). The three prefixes are
  pairwise disjoint and none starts with a genesis format byte, checked at compile time.
- `tests/vectors/record-v1.txt`: five vectors (the format's example, a 100-character incident, a
  context with dots, the longest record, and docs/DEPLOY.md's production smoke-test record),
  each with its entry bytes and leaf hash.
- `tests/vectors/record-classify-v1.txt`: 46 classification vectors, each an entry (hex) and the
  class `classify` gives it (`record`, `unknown-version`, `unknown-kind`, `malformed`,
  `seal-record`, `seal-nudge`, `other`): the five valid vectors and the edges where an
  independent implementation could drift (the version line, the kind line before the length
  check and at its longest, every whole-entry rule, the reserved prefixes, genesis format
  bytes), in a format meant for independent checkers (the Lean model's cross-check).
- `Record::from_bytes` (and so `classify`) searches for a line's newline only as far as the
  longest well-formed line (11 bytes after `rpl-record/` for the version line, 79 for the `kind`
  line): a longer line is malformed whatever follows. The classes are unchanged.
- The example `open_receipt` (`cargo run -p rpl-tlog --example open_receipt -- <genesis>
  <receipt> <entry>`): opens an entry's wire receipt under a genesis, checks it is that entry's,
  and prints what the entry is (`classify`); the operator's check in docs/DEPLOY.md's records
  deploy. Its logic is a function (`open`) that `tests/v0_7_0.rs` includes and tests: a record's
  fields, the genesis, an opaque entry, and the refusals (a malformed record, another entry,
  another log's genesis, a tampered receipt).
- Tests (`tests/v0_7_0.rs`): every refusal class, the grammars, canonicity under every
  single-byte substitution, deletion and insertion of random valid records, the classification,
  the bounded line searches, the prefix facts, the vectors (both files), and the seal scan with records of every class around and
  between seal records: the same verdict on every entry as with ordinary entries in their
  place, the same counted seals and the same alarm.

### Unchanged

- The seal scan (`SealScanner`) reads only entries starting with the seal record's magic, so it
  ignores records, as it ignores nudges (now stated in `seal`'s documentation).

## 0.6.0 (2026-12-10)

**An additive API with two behaviour changes** (hence 0.6.0, not a patch release). Timestamp
authorities pinned by **issuing CA** (the D56 amendment, following the CTO's ruling to follow
accepted practice).

- **Behaviour change 1:** `Genesis::new` encodes **format 3** (`0x03`) where 0.5.0 encoded
  format 2: the same `GenesisParams` give other genesis bytes and another genesis pin, and their
  timestamp-authority pins now mean issuing-CA certificates, not signing certificates.
- **Behaviour change 2:** `WitnessPolicy::policy_digest()` values changed (a v2 header and the
  pin kind), even for the same `WitnessPolicy::from_parts` arguments.
- The engine-facing signatures are unchanged: `TileSet`, `ClientState`, `WitnessPolicy`
  (including `from_parts`, which keeps signing-certificate pins), `TileError` and the `rpl_sig`
  re-export, with default features off. Everything else in the API is added.

Why issuing CAs: a leaf pin made authorities drop out. Microsoft serves several per-HSM signing
certificates at once and replaces them, and leaves expire within one to two years, while no
post-genesis `ParamChange` exists yet. An issuing CA lasts a decade or more.

### Added

- **Genesis format 3** (`GENESIS_FORMAT_CA_PINS = 3`): the layout of format 2 with format byte
  `0x03`, each timestamp-authority pin the SHA-256 of an issuing CA certificate (one to four per
  authority, none repeated within or across authorities, as in format 2). `Genesis::new` encodes
  format 3. `Genesis::from_bytes` decodes format 3 and, unchanged, format 2, whose pins keep
  their meaning (signing certificates). `Genesis::format()` and `Genesis::tsa_pin_kind()`
  (`TsaPinKind`, a re-export of `rpl_tsa::PinKind`) say which. `GENESIS_FORMAT` keeps its
  value 2 (format 2's byte), so code comparing format bytes with it is unaffected. A new vector,
  `tests/vectors/genesis-v3.txt`; `genesis-v2.txt` and every other vector are unchanged.
- No public constructor encodes a format-2 genesis (the orchestrator's choice, 2026-12-10):
  format 2 is decoded for compatibility only, so new leaf-pinned genesis bytes can't be made by
  mistake.
- `WitnessPolicy::tsa_pin_kind()` and `WitnessPolicy::with_tsa_pin_kind(kind)`.
  `WitnessPolicy::from_genesis` takes the genesis's kind; `WitnessPolicy::from_parts` keeps its
  signature and its behaviour (signing-certificate pins), and an engine passing `&[]` for the
  authorities is unaffected.
- Seal records (`SealRequest::check_for_append`, `SealRecord::verify`, the scanner) verify
  tokens under the policy's pin kind (`rpl_tsa::verify_token_with_pin_kind`,
  `rpl_tsa::attestations_with_pin_kind`). Under issuing-CA pins the CA must be in the token,
  directly issue its signing certificate, and validate it as `rpl-tsa` 0.1.2 documents; a token
  whose valid issuers are pinned by two authorities counts for neither.

### Changed

- `WitnessPolicy::policy_digest()` hashes `"rpl-witness-policy-digest/v2\n"` and, last, the pin
  kind (1 signing certificate, 2 issuing CA), so a scan saved under one kind never resumes under
  the other. Saved scan states from 0.5.0 aren't resumed anyway: the verifier versions differ
  (`rpl-tsa` 0.1.2 also refuses a CA as a token's signer).
- Requires `rpl-tsa` 0.1.2.
- TEST-ONLY: the fixture authorities each have an issuing CA (`tests/fixtures/tsa/ca/`) and a
  signing certificate it issued; `common::tsa::authorities` pins the CAs and `common::tsa::token`
  carries both certificates. The earlier signing certificates moved to
  `tests/fixtures/tsa/legacy/` (`legacy_authorities`, `legacy_token`, `legacy_genesis` for
  format 2), byte-identical, so the seal-record vector is unchanged.

## 0.5.0 (2026-12-10)

Resumable seal scans. A seal scan reads every entry of the log from leaf 0 (SPEC §7.2, D59), so
its cost grows with the log; the publisher runs one every `P_seal`. A complete scan with no alarm
can now **save its progress** and a later scan **resume** from it, reading only the entries
after it, with exactly the verdicts of a scan from leaf 0.

**Breaking** (hence 0.5.0): `SealScanner::seal_for` and `SealScanner::first_seal_including`
return `Result<Option<&SealAttestedCheckpoint>, SealError>` instead of an `Option`. A resumed
scanner knows the seals counted before it resumed only by size and leaf index; the old
signature could only answer `None` for one, silently wrong. On a full scan both are `Ok` as
before (`.unwrap()` or `?` at a call site is the whole migration). Everything else is additive.

### Added

- **`scan_state`**: `SealScanState`, a seal scan's saved progress in the canonical, versioned
  encoding `rpl-seal-scan-state/v1` (`SCAN_STATE_MAGIC`): the verifier that reached the
  verdicts (`scan_state_verifier()`, this crate's and `rpl-tsa`'s versions), the digest of the
  policy it ran under (`WitnessPolicy::policy_digest`), the log's `LogBinding`, the checkpoint
  the scan completed, its floor, and every counted seal's size and leaf index.
  `SealScanState::from_bytes` accepts only the canonical encoding (byte-identical round trip) of
  an internally consistent state (counted sizes and leaf indices strictly increasing,
  `1 ≤ size ≤ leaf index < head size`, the floor the last counted size, nothing trailing), and
  caps a count and the origin's length by the input before allocating. The module
  documentation gives the format and the equivalence argument.
- `WitnessPolicy::policy_digest()`: SHA-256 over a canonical, documented encoding of every
  parameter a verdict reads (the binding, the phase, the log keys, the witnesses and `k`, the
  timestamp authorities with their pins, `k_tsa`). A method only: `WitnessPolicy` is otherwise
  unchanged.
- `SealScanner::state()`: the state of a complete scan (`observed() = size(M)`); refused with
  the new `SealError::ScanAlarmed` if the scan raised any alarm (alarms are evidence: a log with
  one gets a full scan every time), `SealError::ScanIncomplete` before the scan is complete, and
  `SealError::UnencodableScanState` for a binding whose context prefix, key-ID domain or origin
  is longer than `MAX_BINDING_FIELD_LEN` (255 bytes), so every exported state decodes.
- `SealScanner::scan_tiles_to(tiles, end)`: reads the entries `observed()..end` from the trusted
  checkpoint's tiles, one at a time, so a missing tile is fetched and the scan goes on from the
  entry that asked; and `SealScanner::state_at(earlier, consistency)`: the state of an earlier
  checkpoint the trusted one extends, once the scan has read exactly its entries (the same bytes
  as a full scan of it exports). Together they let the publisher save the state of the mirror's
  head on the way to the log's checkpoint, from the newer checkpoint's tiles only.
- `SealScanner::resume(policy, state, mirrored, consistency)`: a scanner continuing from `state`
  to a newer trusted checkpoint, after checking the consistency proof from the saved head
  (`SealError::ResumeInconsistent`, a distinct error for a fork or a rollback, including a
  smaller size, another root at the same size, or a non-empty proof where there is nothing to
  prove); `SealError::ScanStateMismatch` for a state of another log (binding) or another
  verifier, and `SealError::ScanStatePolicyMismatch` for one reached under a policy with another
  digest (a pin distrusted locally, say). `observe` continues from the saved head's size.
- `SealScanner::scan_tiles_from(policy, state, mirrored, consistency, tiles)`: the resumed scan
  from tiles, reading only the entries after the saved head, each checked against the new root,
  and judging records against the new head's roots exactly as `scan_tiles` does.
- `SealScanner::reverify_counted(leaf_index, entry, inclusion, consistency)`: re-verifies a
  counted seal (typically one counted before a resume) from its entry, returning its
  `SealAttestedCheckpoint` only if the scan counted exactly that record for its size
  (`SealError::NotCounted` otherwise) and it is valid now (an error, never an alarm, if a
  stricter verifier now refuses it).
- `SealScanner::latest_counted()`, `counted_at()`, `started_at()` and `head()`. On a resumed
  scanner `counted()` holds only the seals counted since the resume (documented); `seal_for` and
  `first_seal_including` answer `SealError::CountedBeforeResume` for an earlier one.
- `SealError` variants (it is `#[non_exhaustive]`): `ScanAlarmed`, `ScanIncomplete`,
  `MalformedScanState`, `ScanStateMismatch`, `ScanStatePolicyMismatch`, `UnencodableScanState`,
  `ResumeInconsistent`, `CountedBeforeResume`, `NotCounted`.
- `tests/v0_5_0.rs`: equivalence of a full scan and a split scan (full scan to `N`, `state()`,
  encode, decode, resume to `M`, the rest) on every entry, the floor, the counted sizes, the
  alarms and the saved state, at **every** split point of a clean log and of three random logs,
  and for records before, at and after the split, a duplicate after the split of a record
  counted before it (its alarm carries the old `counted_at`), a non-increasing record, an
  inconsistent root, too few authorities, a nudge, a split at the genesis alone, at the same
  size, and from an empty tree; a resumed scan reads only the new entry bundles; and the
  refusals (another genesis or origin, another verifier, a fork, a fork in place, a rollback, a
  wrong proof, export after an alarm or before the end, every inconsistency and non-canonical
  encoding, trailing bytes). Also: chained resumes (`0 → N1 → N2 → M`) equal to a full scan;
  `resume` refusing another phase (`NotTimestampAuthorityPhase`), another log's checkpoint
  (`BindingMismatch`), another context prefix or key-ID domain (`ScanStateMismatch`), another
  policy (`ScanStatePolicyMismatch`: a pin distrusted, after which a full scan counts nothing),
  and a non-empty proof at equal sizes or from an empty tree; the policy digest changing with
  each parameter; `reverify_counted` under a stricter policy giving
  `InsufficientAuthorities`, never an alarm; `ScanIncomplete` on a partly observed resumed
  scanner and `ScanAlarmed` before it; a 256-byte key-ID domain refused at export (255 round
  trips); an overlong origin refused before the binding is built; and `scan_tiles_to` with
  `state_at` exporting, at every size `N` of a log, the state a full scan of `N` exports.

### Changed

- `rpl-tsa` 0.1.1 (for `rpl_tsa::VERSION`).
## 0.4.3 (2026-12-10)

A tampered tile is no longer a false fork alarm. **Additive, no breaking change:** no type,
variant or signature changes, and code written against 0.4.2 builds unchanged.

`TileSet::consistency_proof` returns `TileError::InconsistentRoot` both for a tile that doesn't
authenticate against `new.root` and for authenticated tiles that don't prove `old`. The first is
a read error: any party on the path (a CDN, a mirror, storage) can corrupt a tile, so it says
nothing about the log. Only the second is evidence. In 0.4.2, `impl ConsistencyProofs for
TileSet` mapped both to `Ok(None)` ("no proof"), so `ClientState` raised `Alarm::Rollback` on a
tampered tile.

### Added

- `TileSet::prove_consistency(old, new) -> Result<Option<Proof>, TileError>`:
  - `Ok(Some(proof))` if the tiles prove that `new` extends `old`;
  - `Ok(None)` if tiles authenticated against `new.root` show that `new` doesn't extend `old`
    (a proof from authenticated tiles that doesn't verify, equal sizes with different roots, or
    an empty tree whose root isn't `EMPTY_HASH`);
  - `Err(TileError::InconsistentRoot)` if a tile doesn't authenticate against `new.root`, or a
    hash tile has the wrong length. This is a read error with no verdict: retry, or fetch the
    tile elsewhere;
  - `MissingTile`, `InvalidRange` and `Tlog` errors as before.

  Every hash in the proof is read through `tlog_tiles`' `TileHashReader`, which authenticates
  every tile it reads against the tree's root before it returns a hash.
- `tests/v0_4_3.rs` tests five things:
  - every tampered hash tile, whether a flipped byte, truncated or overlong, for several size
    pairs (one with a power-of-two older size), on an honest extension and on a fork; and a
    forked `old` over the same authenticated tiles, which is `Ok(None)` for every pair;
  - the verdicts and errors of `prove_consistency`;
  - `ClientState::serve` (an extension and a stale, smaller checkpoint), `compare` (the mirror's
    entries in either order, and a mirror fork) and `gate` (a checkpoint below and above the
    mirrored one) over tampered tiles, which return the error and leave the state unchanged with
    no alarm;
  - with authenticated tiles, a genuine fork and an equal-size root mismatch, which still raise
    `Alarm::Rollback` (and a smaller checkpoint on another branch), a mirror fork, which raises
    `Alarm::MirrorFork`, and a gate of a forked checkpoint, which raises `Alarm::Clash`;
  - the seal scan, which raises `SealAlarm::InconsistentRoot` from authenticated tiles. The same
    log-signed record spliced into another log's entry bundle, a malformed bundle, or any
    tampered hash tile is `ScanError::Tile` instead, and raises no alarm.

### Changed

- `impl ConsistencyProofs for TileSet` uses `prove_consistency`. It answers `Ok(None)` only on
  authenticated evidence, and a tile that doesn't authenticate is now
  `Err(TileError::InconsistentRoot)`, the trait's "no verdict, retry later". So `ClientState`
  returns the error and changes nothing, where it used to raise `Alarm::Rollback`. A genuine fork
  still raises `Alarm::Rollback` in every path. `tests/tiles.rs`'s end-to-end test now checks
  this.
- `TileSet::consistency_proof` is unchanged: same signature, same results. Its documentation now
  names the conflation and points to `prove_consistency`.
- Documentation: `ConsistencyProofs::consistency_proof` and `ProofCache::insert` now say that
  `Ok(None)` / `None` is a verdict, for authenticated evidence of non-extension only (or the
  log's own answer that it has no proof); data that fails authentication must be `Err`, and
  never cached as `None`. `SealScanner::observe` says why `consistency_proof` is safe after
  `root_at` and points to `prove_consistency` elsewhere.

## 0.4.2 (2026-12-10)

The seal nudge. **Additive:** nothing in 0.4.1 changes, so code written against 0.4.1 builds
unchanged.

The sequencer writes its seal floor before a seal record enters its pool. If the record is then
lost (a crash before its sequencing round) and the log stays idle, the log's size stays at the
floor and every later seal is refused (`size(S) ≤ floor`), while entries that already have
receipts stay unsealed. A **seal nudge** is the one ordinary entry the operator appends, only in
that state, so that a seal of the larger tree can be taken. The floor rule itself is unchanged.

### Added

- `seal::SEAL_NUDGE_MAGIC` (`"rpl-seal-nudge/v1\n"`), `seal::SEAL_NUDGE_PREFIX`
  (`"rpl-seal-nudge/"`), `seal::seal_nudge_entry(floor)` (the canonical entry
  `rpl-seal-nudge/v1\n<floor>\n`) and `seal::is_seal_nudge` (the prefix `add-entry` refuses, next
  to `is_reserved_entry`). A nudge is **not** a reserved entry: the scan ignores it, it raises no
  alarm and moves no floor, and it needs a seal like any other entry. The `seal` module
  documentation describes it.
- `api::SEAL_NUDGE_PATH` (`"seal/nudge"`, the operator's endpoint) and `api::SEAL_FLOOR_HEADER`
  (`"rpl-seal-floor"`, the header on a `409` from `seal` that refused `size(S) ≤ floor`, naming
  the floor).
- `tests/v0_4_2.rs`: the format and prefixes, and a scan over a log holding a nudge between two
  seal records (both count, no alarm).

## 0.4.1 (2026-12-10)

Seal records (SPEC v0.3.4, D57, the CTO's A′): in the timestamp-authority phase a seal's time
comes only from its **seal record**, one log entry holding the seal's checkpoint and its RFC 3161
tokens, signed by the log key under the new signature kind 3. **Additive:** every 0.4.0 signature
is unchanged, so code written against `tlog-api-v0.4.0` builds unchanged (`SignatureKind` was
already `#[non_exhaustive]`, so its new variant isn't a breaking change).

### Added

- **`seal`** ([`seal`](src/seal.rs), normative module documentation and the vector
  `tests/vectors/seal-record-v1.txt`):
  - the formats `rpl-seal-request/v1` (the operator's `POST /seal` body, `SealRequest`),
    `rpl-seal-record/v1` (the log entry, `SealRecord`, starting with the magic line
    `SEAL_RECORD_MAGIC`) and the kind-3 note `rpl-seal/v1` (the checkpoint text the tokens
    attest, the token count and each token's SHA-256), with strict parsing and the 65 535-byte
    entry budget (`SealRequest::record_len` is exact; `SealRequest::sign` refuses an oversize
    record before signing with `SealError::TooLarge`);
  - `SealRequest::check_for_append`: the sequencer's checks before appending (every token
    valid, no authority twice, at least `P_k_tsa`, the root the log's own at `size(S)`);
  - `SealRecord::verify`: validity at a leaf index (the kind-3 signature, `0 < size(S) ≤ i`, the
    root consistent with the log, at most `|P_tsa_list|` distinct tokens matching their signed
    hashes, at least `P_k_tsa` authorities taking the first valid token per authority) and
    finality (a trusted checkpoint `M` covering the record, with the record's inclusion proof
    and the consistency proof from `S` to `M`; no full tree). It returns a
    `VerifiedSealRecord`, which deliberately does **not** implement `AttestedTimes` and exposes
    no token times (only the names of the authorities that met the rule, `authorities()`): `S`
    is a seal only when its record counts, which only the log-order scan can decide;
  - `SealScanner` (with `scan_tiles`): the log-order scan deciding which records count (the
    first valid record per size, sizes strictly increasing). It reads **every** entry of a
    trusted checkpoint `M`'s tree from leaf 0, contiguously, each authenticated against `M`
    (`observe` takes every entry's inclusion proof, refuses a gap or a repeat with
    `SealError::OutOfOrder`, and `observed()` says how far it has read), and leaf 0 must be the
    log's genesis (`SealError::GenesisMismatch`, also from `scan_tiles`). Its counted seals,
    `SealAttestedCheckpoint` (made only by the scan), implement `AttestedTimes` with the counted
    tokens' `genTime`s (one per authority), so `checkpoint_time`, `latest_time`,
    `committed_before` and `receipt_status` work on them unchanged. Relying parties scan seal
    records in log order and take times only from the scan;
  - `SealAlarm`, raised for every structural defect in a record whose kind-3 signature
    verifies: malformed (record framing or note), another origin, `size(S)` 0 or past its own
    index, a root that isn't the log's (judged only on a root proven to be the log's), more
    tokens than `|P_tsa_list|`, duplicate tokens, a carried token that isn't the one its note
    lists, and a size not above an earlier valid record's. A structurally sound record whose
    tokens don't reach `P_k_tsa` is ignored without an alarm (`SealVerdict::Ignored` with
    `SealError::InsufficientAuthorities`): tokens can stop verifying with no fault by the
    operator. `SealVerdict`, `ScanError`;
  - `is_reserved_entry` and `SEAL_RECORD_PREFIX` (`"rpl-seal-record/"`): what the sequencer's
    `add-entry` refuses, so only `/seal` appends seal records.
- `SignatureKind::SealRecord` (kind 3); `WitnessPolicy` verifies kind-3 notes.
- `tiles::root_tiles(size, tree_size)` and `TileSet::root_at(cp, size)`: the log's root at an
  earlier size, from hash tiles authenticated against a checkpoint (an empty checkpoint must
  have the empty root).
- `api::SEAL_PATH` (`"seal"`).
- TEST-ONLY: the fixture authorities `tests/fixtures/tsa` (P-384 certificates and their committed
  private keys, with `gen.sh`), the token builder `tests/common/tsa.rs`, and the example
  `test_only_seal_request` that mints a seal request for a local dev sequencer. Dev-dependencies
  `der`, `p384` and `x509-cert` sign the TEST-ONLY tokens; no runtime dependency changes.

### Migration

None needed. To use seal records: a verifier in the timestamp-authority phase scans the log
with `SealScanner`, every entry from leaf 0 (or verifies one with `SealRecord::verify` and a covering
checkpoint, which shows validity and finality only), and passes the scan's counted
`SealAttestedCheckpoint` wherever a witnessed `CosignedCheckpoint` went before
(`checkpoint_time`, `receipt_status`, …). A sequencer refuses
`add-entry` bodies for which `seal::is_reserved_entry` holds.

### Documentation

- `time`: `T_ckpt`'s bound (O23) is now proved in Lean (`lean/ProvenanceLedger/Time.lean`:
  `O23_ckpt`, `O23_late`, and `tCkpt_eq_lowerMedian`, which ties the proof's `T_ckpt` to
  `lower_median`).

### Not in this release

`ParamChange` after genesis (so seals verify under the genesis's `P_tsa_list` and `P_k_tsa`), the
cutover out of the timestamp-authority phase, and the reserved composite witness cosignature.

## 0.4.0 (2026-12-10)

The median `T_ckpt` and genesis format 2 (SPEC v0.3.4: D54, D55, D56). **Breaking:** every
genesis encoding and pin changes, `TimestampAuthority` changes shape, and overdue receipts are
judged on the median. Counting a seal's logged TSA tokens (D57) is being redesigned and comes in a
later release.

### Breaking changes from 0.3.1, with migration

- **Genesis format 2** ([`genesis`](src/genesis.rs), SPEC §7.8, D56). `GENESIS_FORMAT` is now 2.
  An authority entry is `str8 name`, `u8 pin count (1..=4)`, then `pin count × u8[32]`; every
  other field is as in format 1. **Format 1 is retired:** `Genesis::from_bytes` rejects its
  format byte with `GenesisError::UnsupportedFormat(1)`. Every genesis encoding and pin changes,
  so everything signed under a 0.3 genesis stops verifying (nothing was deployed). The vector
  `tests/vectors/genesis-v1.txt` is replaced by `genesis-v2.txt`, and
  `tests/vectors/entry-receipt-v1.txt` is regenerated (its genesis, pin and signature change; the
  receipt format doesn't). *Migration:* rebuild every genesis (`rpl-ops genesis`; its JSON
  changes, below) and re-sign.
- **`TimestampAuthority { name, cert_hash: [u8; 32] }` becomes `TimestampAuthority { name, pins:
  Vec<[u8; 32]> }`** (one to four SHA-256 certificate pins, counted once by name). *Migration:*
  `TimestampAuthority { name, cert_hash: h }` → `TimestampAuthority::single(name, h)` (new), or
  `pins: vec![h]`; reads of `t.cert_hash` → `t.pins[0]` (or all of `t.pins`).
- **Authority-list rules** (in `Genesis::new`, `Genesis::from_bytes` and
  `WitnessPolicy::from_parts`): each authority has one to four pins (`MAX_TSA_PINS`), no pin
  appears twice anywhere in the list (within one authority or across two; 0.3 only compared the
  single hashes across authorities), and at most 64 authorities (`MAX_TSAS`, `rpl-tsa`'s limit).
- **`receipt_status` judges `Overdue` on the median `T_ckpt`** (the lower middle
  `t_{⌊(m−1)/2⌋}`, D54), with `T_ckpt − 1 s > merge_deadline + skew`; 0.3 used the earliest
  cosignature time, which one backdating witness could pull back to suppress every accusation.
  The signature is generalised from `cp: &CosignedCheckpoint` to
  `cp: &(impl AttestedTimes + ?Sized)` (so a `&dyn AttestedTimes` works too): a call with a
  `&CosignedCheckpoint` compiles unchanged (only a use as a function pointer would need a
  type annotation). *Migration:* none in code; results change where witnesses' times disagree.
  **Without attestations (`k = 0`), `Overdue` still falls back to the caller's own clock** past
  the deadline: that is the local stall alarm, not evidence, now documented loudly and available
  on its own as `local_overdue_alarm` (below).
- **`time::committed_before`** is generalised the same way (`&(impl AttestedTimes + ?Sized)`),
  with the same semantics for a `CosignedCheckpoint`.
- **New dependency:** `rpl-tsa` 0.1.0 (path dependency, re-exported as `rpl_tlog::rpl_tsa`), for
  `PinnedAuthority` and the authority-list limits. It brings RustCrypto's `rsa`, `p384`,
  `x509-cert` and `der` into the tree, including the sequencer Worker's; they could be put behind
  a feature later. The `wasm32` builds are unaffected.

### Unchanged

`WitnessPolicy::from_parts(binding, log_keys, witnesses, k, timestamp_authorities, k_tsa,
bootstrap)` keeps its signature: a consensus engine calling it with `&[]` and `0` for the
authorities compiles and behaves as before. `ClientState` (and its snapshot, alarm, gate and
compare types), `Checkpoint` and `verify_extends`, `ConsistencyProofs` and `ProofCache`, the
`tiles` planners and `TileSet`, `memlog`, `mirror`, `api`, `composite` (`LogBinding`,
`LogSigner`, `CompositeNoteVerifier`), `WitnessPolicy::{from_genesis, open}`, `CosignedCheckpoint`
(including `earliest_cosign_time` and `latest_cosign_time`), and the receipt types and wire format
keep their signatures.

### Added

- **Time over any attested seal** ([`time`](src/time.rs)): the sealed trait `AttestedTimes`
  (implemented by `CosignedCheckpoint`; the TSA-attested seal of D57 will implement it inside this
  crate),
  `checkpoint_time` (`T_ckpt`, the lower-middle median), `latest_time` (`T_late`) and
  `lower_median`; each returns `None` with no attestations. The O23 property (the lower middle lies
  between honest times when `2f < k ≤ m`) is checked exhaustively for `m ≤ 7`; the Lean proof of
  O23 follows.
- **`local_overdue_alarm(receipt, now, skew_ms)`**: the relying party's local stall alarm,
  `now > merge_deadline + skew_ms` on the caller's clock (SPEC §7.1); never third-party evidence.
- **`receipt_status_with_leaf`**: given the leaf hash the seal holds at the receipt's leaf index
  and its inclusion proof, returns `Included` if it is the receipted entry (whatever the
  deadline: never a false accusation) and `Overdue` immediately if it is another entry, even
  before the deadline and even on an unattested log-signed checkpoint, since the log's own
  signatures prove the contradiction (SPEC §7.1).
- `impl rpl_tsa::PinnedAuthority for TimestampAuthority`; `genesis::MAX_TSA_PINS` (4) and
  `genesis::MAX_TSAS` (64, SPEC §7.8's `m ≤ 64`), which are `rpl-tsa`'s own limits.
- Documentation: one organisation per authority (D55) can't be checked in code; the genesis
  documentation records each entry's operator. The cutover `ParamChange` out of the
  timestamp-authority phase is still out of scope.

### Not in this release

Counting a seal's RFC 3161 tokens (D57): the token record and the window rule of spec v0.3.4 are
being redesigned, so no TSA-attested seal type exists yet; a seal in the timestamp-authority
phase opens with `WitnessPolicy::open` (`k = 0`) and carries no attestation times.

### `rpl-ops` and `rpl-log-worker`

`rpl-ops genesis` JSON: each authority's `"cert_hash": "<hex>"` becomes `"pins": ["<hex>", …]`
(one to four). The dev genesis's placeholder authorities have one pin each, and the committed
`crates/rpl-log-worker/genesis.dev.bin` is regenerated in format 2.

## 0.3.1 (2026-12-09)

Additive only: every v0.3.0 signature is unchanged, so code written against `tlog-api-v0.3.0`
builds unchanged. For the sequencer (`crates/rpl-log-worker`).

### Added

- **The entry-receipt wire format `rpl-entry-receipt/v1`** ([`receipt`](src/receipt.rs)): one
  entry's receipt as the sequencer's `add-entry` response body and `GET /receipt/<index>` body: a
  header (version, leaf index, entry hash, proof length `n ≤ 64`, `n` proof hashes), an empty
  line, then the signed `rpl-receipt-batch/v1` note verbatim. Parsing is strict (canonical
  decimals and base64, no trailing bytes, a note that re-serializes to the same bytes).
  `Receipt::to_wire`, `Receipt::from_wire(bytes, policy)`, and `ReceiptWire` (`to_bytes`,
  `from_bytes`, `open`), with the constants `RECEIPT_WIRE_VERSION`, `MAX_WIRE_PROOF_LEN`,
  `MAX_WIRE_NOTE_LEN` and `MAX_RECEIPT_WIRE_LEN`; a test vector in
  `tests/vectors/entry-receipt-v1.txt`. (The name is new, so it can't be confused with v0.2's
  retired `rpl-receipt/v1` receipt note.)
- `ReceiptError::MalformedWire` (the enum is `#[non_exhaustive]`).
- `tiles::leaf_hash_tiles(range, size)` and `TileSet::leaf_hashes(cp, range)`: the leaf hashes of
  a range of entries, read from the hash tiles and checked against a checkpoint's root (what the
  sequencer reads back to build a batch's Merkle tree).

### Changed

- Documentation only: `api`'s description of `add-entry` now names the wire format and the
  status codes the sequencer returns.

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
  `UnsupportedWitnessAlgorithm(name)` and `Binding` are added. `WitnessError` and
  `ReceiptError`, like the new `CompositeError`, `GenesisError`, `SignatureKind`, `WitnessAlg`
  and `BootstrapPhase`, are `#[non_exhaustive]`, so later releases (TSA verification,
  `ParamChange`, composite witnesses) can add variants without a breaking change: match them
  with a wildcard arm.
- **`WitnessPolicy::open` classes lines differently.** A line under a listed name (the origin or
  a witness name) but an unlisted key, which v0.2 skipped silently, is now reported in
  `CosignedCheckpoint::ignored_signers`; this is where Ed25519 log signatures and
  `cosignature/v1` lines land. `invalid_signers` still lists listed keys whose line failed; once
  a log key has verified on a note, its later lines are skipped without verifying (or being
  reported). A note whose text is longer than 65 535 bytes (more than a log signature can cover)
  is rejected as `MalformedCheckpoint` before it is parsed.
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
  - `receipt_status(receipt, cp, inclusion, now, skew_ms)` takes the new `Receipt` and a new
    `skew_ms` parameter, and returns `Pending` for a checkpoint opened under any other
    `LogBinding` (prefix, key-ID domain, origin or pin). **`Overdue` is judged on the earliest
    attestation:** for a witnessed checkpoint, `earliest_cosign_time() − 1 s > merge_deadline +
    skew_ms` (v0.2 used `latest_cosign_time() > merge_deadline`, which one compromised witness
    could trip with a far-future timestamp); for an unwitnessed one, `now > merge_deadline +
    skew_ms`. Overdue is an accusation, so it reads a time colluding witnesses can't push later.
    SPEC O9a's wording should follow (to be raised with the SPEC).
  - Inclusion proofs longer than 64 hashes are rejected before they are copied
    (`Receipt::open`, `receipt_status`, `is_entry_zero_of`); a batch text longer than 65 535
    bytes or with more than seven lines is rejected without collecting its lines.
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
- `WitnessPolicy::from_parts`, `binding`, `genesis_pin`, `bootstrap`, `timestamp_authorities`,
  `k_tsa`.
- `LogBinding::is_entry_zero_of` (for a tenant without a `Genesis`).
- `CompositeNoteVerifier::from_vkey` requires the key's name to be the binding's origin
  (`CompositeError::NameMismatch`).
- Re-exports of `signed_note`'s `Note`, `NoteError` and `NoteSignature`.
- `CosignedCheckpoint::genesis_pin`, `binding`, `log_algorithms`, `witness_algorithms`,
  `ignored_signers`, `earliest_cosign_time`; `Receipt::binding`.
- `receipt`: `ReceiptBatch` (`to_text`, `from_text`, `sign`, `open`, `check_terms`), `BatchTree`
  (the batch root and per-entry inclusion proofs from a list of leaf hashes),
  `RECEIPT_BATCH_VERSION`.
- Test vectors: `tests/vectors/composite-v1.txt` (RPL's binding with codes 1 and 3, kinds 1
  and 2; and code 1, kind 1 under the binding of a consensus engine that depends on this crate,
  prefix `stationhouse/engine-tlog/1/`, key-ID domain `stationhouse/key/1`) and
  `tests/vectors/genesis-v1.txt`.

### Validation rules (genesis and `from_parts`)

- Witness public keys and timestamp-authority certificate hashes must be pairwise distinct,
  across names (one key under two names would fill two of the `k` slots).
- Witness names (and the names in parsed verifier keys) can't contain control characters.
- The timestamp-authority phase has no witnesses (`k = 0`, SPEC §7.4).
- A binding's `ctx_prefix` ends with `/`, and an origin can't start with `/`. Tenants must
  choose prefixes neither of which is a prefix of the other (documented in `composite`).
- `Genesis::from_bytes` rejects an input longer than one log entry right after the format byte,
  and bounds every pre-allocation by the input that remains.

### Not yet implemented

RFC 3161 timestamp-authority verification (the genesis pins the authorities only), the median
`T_ckpt`, the composite witness cosignature (reserved), and parameter changes after genesis
(`ParamChange`, SPEC §7.5).

## 0.2.1

Tile reading (`tiles`) implemented; no signature changed from the v0.2.0 API.

# Confirmation Review: O28 and O29 (`rpl-record/v1`, `assessment-commitment/1`)

**Verdict: Approve**

## Verification Summary

All findings from `review/REVIEW.md` (**M1–M2**, **m1–m3**, **N1–N3**) have been fixed cleanly in commit `6b90c08` ("fix round 1"). All checks were re-run on the fixed tree:

- **Quint (0.35.0, Rust backend):**
  - `quint typecheck records.qnt`: ok
  - `quint test --main=records_closed records.qnt`: 21 passing; `--main=records_open`: 10 passing
  - `quint run --invariant=inv --max-samples=20000 --max-steps=12` on `records_closed` and `records_open`: no violations
  - All 14 vacuity witnesses in `.github/workflows/quint.yml:84-97` replayed on their recorded seeds: all 14 violated as expected; `wit_opaque` and `wit_genesisLookalike` on `records_closed`: not violated
  - All 4 newly added seeded faults (`allowedKinds`, `allowedContexts`, `WRITERS.contains`, and `nudge`'s `SEAL_TOKEN` guard) independently tested on temporary copies of `spec/quint/records.qnt` (`--main=records_closed --invariant=inv --max-samples=20000 --max-steps=12`): all 4 violated `inv`
- **Lean 4:**
  - `cd lean && lake build --wfail && lake build --wfail record-vectors`: ok
  - `lake env lean -DwarningAsError=true AxiomCheck.lean`: 1202 theorems checked (`propext` and `Quot.sound` only; no `sorry`, `axiom`, `native_decide`, or `Classical.choice`)
  - `lake exe record-vectors --check ../crates/rpl-tlog/tests/vectors/record-v1.txt`: 5/5 vectors agree
  - `lake exe record-vectors --check-classify ../crates/rpl-tlog/tests/vectors/record-classify-v1.txt`: 46/46 vectors agree
  - End-to-end composability test (via `lake env lean --stdin`) composing `recordRoute_sound`, `Records.Reachable`, `Records.records_inv`, and `classify_abstract` over an arbitrary `cfg : Records.Config` with configured writers: typechecked with `[propext, Quot.sound]` only
  - Negative vector checks for N3 (31-byte `leaf_hash`, duplicate `writer`, extra key, missing `incident`): all 4 exited 1 with the expected error messages
- **Rust changes in `6b90c08`:** `crates/rpl-tlog/src/record.rs:619-689` bounds the first-line and kind-line newline searches to `MAX_VERSION_LINE = 11` and `MAX_KIND_LINE = 79`, which is semantically identical to unbounded search (no valid version or kind line exceeds those lengths); `crates/rpl-log-worker/src/frontend.rs:155-190` only refines a log message. Model fidelity is preserved.

---

## Disposition of Prior Findings

### M1 (Major) — Byte-to-O28 bridge (`RecordFormat.lean`, READMEs) — **Fixed**
- `classify_abstract` (`lean/ProvenanceLedger/RecordFormat.lean:1006-1034`) now quantifies over every `cfg : Records.Config` satisfying `hk : ∀ k, cfg.known k = decide (k = "assessment-commitment/1")`; the writerless `acCfg` is removed.
- `abstractOf` (`RecordFormat.lean:988-990`) now populates `writer` and `context` from `parse b` via zero-axiom `asciiString` (`RecordFormat.lean:970`).
- `recordRoute` (`RecordFormat.lean:1053-1056`) now checks `allowedKinds w AC_KIND` alongside `r.writer = w` and `allowed w r.context`, and `recordRoute_sound` (`RecordFormat.lean:1076-1099`) directly concludes `Records.recordOk cfg (asciiString w) (abstractOf b) = true` as well as the exact `abstractOf b` fields.
- `isRecordPrefix_headOf` (`RecordFormat.lean:942-961`) explicitly bridges `Records.isRecordPrefix (headOf b) = startsWith RECORD_PREFIX b`.
- Docs (`RecordFormat.lean:50-68`, `Records.lean:17-22`, `lean/README.md:19`, `spec/quint/README.md:175`) accurately state the bridge theorems, including that `recordRoute_sound` is soundness-only and that `authenticated_writer` is outside `recordRoute`.
- Independently verified end-to-end composability with `Records.records_inv` over a real `Config` with writers, and verified all `wit`/`drop_` witnesses (`Witness/RecordFormat.lean:431-505`) and `AxiomCheck.lean`.

### M2 (Major) — Unexercised `allowedKinds`, shared `recordOk` in `inv_records`, seeded faults — **Fixed**
- `spec/quint/records.qnt:62-77` adds `AC2 = "other-known/1"` to `KNOWN_KINDS` and `KINDS` (allowlisted for `"lab"` only) and adds unconfigured writer `"eve"` (with allowlists `AC1`, `ctx-a`) to `LEAKED` in both `records_closed` and `records_open`, with `otherKnownKindTest`, `labOtherKnownKindTest`, and `unconfiguredWriterTest` (`records.qnt:298-307`, mirrored with single-guard `#guard`s in `Witness/Records.lean:102-135`).
- `inv_records` states `recordOk`'s six conditions individually in both `spec/quint/records.qnt:203-210` and `lean/ProvenanceLedger/Records.lean:272-281` (and `record_fields` at `Records.lean:560-571`).
- Independently confirmed that dropping `allowedKinds`, `allowedContexts`, `WRITERS.contains`, or `nudge`'s `SEAL_TOKEN` guard from `records.qnt` each triggers an `inv` violation.

### m1 (Minor) — Token distinctness assumption (`authenticated_writer`) — **Fixed**
- Explicitly documented as a modeling assumption in `spec/quint/records.qnt:28-34`, `lean/ProvenanceLedger/Records.lean:36-42`, and `spec/quint/README.md:176`.

### m2 (Minor) — `Witness/RecordFormat.lean` witnesses and `rustTable` — **Fixed**
- Added `field_append.wit`, `field_append.drop_hn`, `field_append.drop_hok`, and `wit` for `validWriter_nl`, `validContext_nl`, `validIncident_nl`, `validHex64_nl`, and `parseBody_eq_some` (`Witness/RecordFormat.lean:278-312`), with `lean/README.md:20` explicitly noting the `prefixes_not_genesis` bounded-quantifier exception.
- Added the 3 missing whole-entry cases (`withLine 5 bytes!"incident hugging-fäce"`, `example_bytes ++ [0x80]`, `example_bytes.dropLast`) to `rustTable` (`Witness/RecordFormat.lean:206-208`, `#guard rustTable.length == 64`).

### m3 (Minor) — Redundant hypothesis `h₂` in `encode_injective` — **Fixed**
- `encode_injective` (`RecordFormat.lean:630-654`) now takes only `h₁ : valid r₁ = true` and `he : encode r₁ = encode r₂`, proved via `nlCount_encode` (`RecordFormat.lean:607-618`) and `line_eq` (`RecordFormat.lean:621-626`), with `encode_injective.drop_h₁` via `weaken%` and full `wit`/`drop_` witnesses for `line_eq` (`Witness/RecordFormat.lean:344-379`).

### N1 (Nit) — `.github/workflows/quint.yml` witness parity — **Fixed**
- `.github/workflows/quint.yml:84-97` now replays all 14 `records.qnt` vacuity witnesses on the updated seeds matching `spec/quint/README.md:212-227`. Verified all 14 violate as expected.

### N2 (Nit) — `Records.lean` dummy `kind := some ""` — **Fixed**
- Changed to `none` in `genesisEntry`, `sealEntry`, `nudgeEntry` (`Records.lean:146-148`) and `opaqueE` (`Witness/Records.lean:76`).

### N3 (Nit) — `RecordVectors.lean` exact keys and `leaf_hash` length — **Fixed**
- `RecordVectors.check` (`RecordVectors.lean:81-93`) enforces exactly the 6 keys each once and checks `leaf_hash` is 32 bytes; all 4 broken-vector cases verified to exit 1.

---

## Remaining / New Findings

### Blocker / Major / Minor
None.

### Nit (non-blocking)

#### N4. `RecordVectors.checkClass` omits exact-key validation and has a minor docstring splice
- **Location:** `lean/RecordVectors.lean:18-26`, `lean/RecordVectors.lean:114-125`
- **Issue:** Unlike `check` (`RecordVectors.lean:82-85`), the cherry-picked `checkClass` does not check that each classification vector has exactly the keys `["entry", "class"]` once (duplicate or extra keys would be ignored by Lean, though Rust's `record_classification_vectors` checks exact 3-line blocks). Additionally, the sentence `"The file's leaf_hash ..."` at line 22 was spliced after the `--check-classify` paragraph rather than remaining with the `--check` paragraph.
- **Fix:** Add the same exact-key guard (`let keys := ["entry", "class"]`) to `checkClass` and move the `leaf_hash` / `--check` format sentences back into the first paragraph of the module docstring.

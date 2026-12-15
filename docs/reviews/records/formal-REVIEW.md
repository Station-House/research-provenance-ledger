# Formal Verification Review: O28 and O29 (`rpl-record/v1`, `assessment-commitment/1`)

**Verdict: Request changes**

## Summary

The core formal work is clean, idiomatic, and well engineered:

- **O29 byte-level encoding and classification (`lean/ProvenanceLedger/RecordFormat.lean`):** Canonicity (`parse_canonical`), round trip (`parse_encode`), length bound (`encode_length`), prefix disjointness (`prefixes_not_prefix`, `startsWith_disjoint`, `prefixes_not_genesis`, `encode_prefixes`), and `classify` (including the stricter `rpl-record/v<N>\n` unknown-version rule) are all stated and proved over arbitrary `List UInt8` byte strings, faithful to `crates/rpl-tlog/src/record.rs`.
- **O28 append-path proofs (`lean/ProvenanceLedger/Records.lean`):** All seven conjuncts of `records.qnt`'s `inv` are proved unconditionally for all reachable states and arbitrary configurations, with complete `wit`/`drop_` hypothesis-necessity coverage in `Witness/Records.lean`.
- **Toolchain & hygiene:** No `sorry`, `axiom`, `native_decide`, or `Classical.choice`. All checks ran cleanly in this review:
  - `quint typecheck records.qnt`: ok
  - `quint test --main=records_closed records.qnt`: 18 passing; `--main=records_open`: 10 passing
  - `quint run --invariant=inv --max-samples=20000 --max-steps=12` on `records_closed` and `records_open`: no violations
  - All 14 documented vacuity witnesses replayed on their recorded seeds: all violated as expected; `wit_opaque` and `wit_genesisLookalike` on `records_closed`: not violated
  - `cd lean && lake build --wfail`: ok
  - `lake env lean -DwarningAsError=true AxiomCheck.lean`: 1170 theorems checked (`propext` and `Quot.sound` only)
  - `lake exe record-vectors --check ../crates/rpl-tlog/tests/vectors/record-v1.txt`: 5/5 vectors agree

There are **no Blockers**, **2 Major** findings (an incomplete byte-to-O28 bridge in `RecordFormat.lean` that falls short of its documented claims, and an unexercised `allowedKinds` guard plus shared transition/invariant `recordOk` predicate in `records.qnt`), **3 Minor** findings, and **3 Nits** that should be addressed before approval.

---

## Blocker

None.

---

## Major

### M1. Byte-to-O28 bridge does not actually connect `recordRoute` to `Records.recordOk` and specializes `classify_abstract` to a writerless dummy config

- **Location:** `lean/ProvenanceLedger/RecordFormat.lean:877-901`, `lean/ProvenanceLedger/RecordFormat.lean:942-972`, `lean/README.md:19`, `spec/quint/README.md:171`
- **Issue:**
  1. `classify_abstract` (`RecordFormat.lean:900-901`) is stated only for `acCfg` (`RecordFormat.lean:883-885`), which sets `writers := fun _ => false`, `kinds := fun _ _ => false`, and `contexts := fun _ _ => false`. Because `acCfg` admits no writers, `classify_abstract` cannot be composed directly with `Records.records_inv` for any real `Config` (not even `Witness.Records.closedCfg` or `openCfg`), even though `Records.classify` depends only on `cfg.known`.
  2. `abstractOf b` (`RecordFormat.lean:879-880`) hardcodes `writer := ""` and `context := ""` instead of extracting them from `parse b`. As a result, `Records.recordOk cfg w (abstractOf b)` is false for every real writer `w`, and `recordRoute_sound` (`RecordFormat.lean:953-972`) never mentions `Records.recordOk` (nor `(abstractOf b).kind = some "assessment-commitment/1"`), contrary to the claims in `RecordFormat.lean:950`, `lean/README.md:19`, and `spec/quint/README.md:171` ("what `/add-record` accepts is the model's `recordOk` (`recordRoute_sound`)").
  3. `recordRoute` (`RecordFormat.lean:945-948`) omits the writer's `kinds` allowlist check (`frontend.rs:441`, `Records.lean:154`). While `config.rs:246-254` currently ensures every configured writer allows `assessment-commitment/1` because `KNOWN_KINDS` is a singleton, `recordRoute` drops a guard that `frontend.rs::in_scope` and `Records.lean::recordOk` both enforce.
  4. There is no explicit bridge lemma `Records.isRecordPrefix (headOf b) = startsWith RECORD_PREFIX b` tying `Records.inv_records`'s guard directly to byte-level `is_record_entry`.
- **Fix:**
  1. Generalize `classify_abstract` to any `cfg : Records.Config` satisfying `∀ k, cfg.known k = decide (k = "assessment-commitment/1")` (and drop `acCfg`).
  2. Define a pure ASCII conversion `def asciiString (bs : Bytes) : String := String.ofList (bs.map fun b => Char.ofNat b.toNat)` (confirmed zero-axiom in Lean 4 core) and populate `abstractOf b`'s `writer` and `context` from `parse b` (leaving `""` on `none`).
  3. Add `allowedKinds : Bytes → Bytes → Bool` to `recordRoute`, and prove `recordRoute_sound` implies `Records.recordOk cfg (asciiString w) (abstractOf b) = true` for any `cfg` agreeing with `allowedKinds`/`allowed` and `known = (· == "assessment-commitment/1")`.
  4. Add `theorem isRecordPrefix_headOf (b : Bytes) : Records.isRecordPrefix (headOf b) = startsWith RECORD_PREFIX b`.

### M2. `records.qnt` never exercises `allowedKinds` (implied by `KNOWN_KINDS`), shares `recordOk` between transition and invariant, and omits allowlist guards from seeded faults

- **Location:** `spec/quint/records.qnt:51-59`, `spec/quint/records.qnt:93-96`, `spec/quint/records.qnt:187-191`, `lean/ProvenanceLedger/Records.lean:260-265`, `spec/quint/README.md:225-233`
- **Issue:**
  1. In `spec/quint/records.qnt:55-57`, `KNOWN_KINDS = Set(AC1)`, `allowedKinds("platform") = Set(AC1)`, and `allowedKinds("lab") = Set(AC1, FUTURE)`. Thus `KNOWN_KINDS ⊆ allowedKinds(w)` for every `w ∈ WRITERS`, making `allowedKinds(w).contains(e.kind)` completely redundant with `KNOWN_KINDS.contains(e.kind)` in `records.qnt`. Dropping `allowedKinds` from `addRecord` causes zero invariant violations in either `records_closed` or `records_open`, and no `run` test checks a writer submitting a *known* kind outside its own `allowedKinds`.
  2. Both the transition `addRecord` (`records.qnt:141`; `Records.lean:205`) and the invariant `inv_records` (`records.qnt:190`; `Records.lean:264`) call the same helper `recordOk`. Because no other conjunct of `inv` mentions `allowedContexts` or `allowedKinds`, deleting either check from `recordOk` would weaken transition and invariant together without breaking `inv`.
  3. Consistent with (1) and (2), the seeded-fault list in `spec/quint/README.md:225-233` ("Each guard is needed") omits `allowedKinds`, `allowedContexts`, and `nudge`'s `SEAL_TOKEN` guard. In addition, `WRITERS.contains(writerOf(c))` (`records.qnt:141`) is never exercised because `step` (`records.qnt:158-167`) never supplies `WriterTok("eve")` for an unconfigured writer (and no refusal test checks it).
- **Fix:**
  1. Add a second known kind (e.g., `AC2 = "other-known/1"` in `KNOWN_KINDS` and `KINDS`) allowed for `"lab"` only, and add a refusal test for `"platform"` submitting `AC2`. Also add a refusal test (and adversary credential or test case) with `WriterTok("eve")` so `WRITERS.contains(writerOf(c))` is exercised.
  2. Inline the atomic conditions of `recordOk` (`head == RecV1`, `wf`, `KNOWN_KINDS.contains(kind)`, `writer == auth`, `allowedKinds(auth).contains(kind)`, `allowedContexts(auth).contains(context)`) directly into `inv_records` in both `spec/quint/records.qnt:187-191` and `lean/ProvenanceLedger/Records.lean:260-265` (matching `Records.lean:535-540`'s `record_fields`).
  3. Add seeded faults for `allowedKinds`, `allowedContexts`, `WRITERS.contains(...)`, and `nudge`'s `SEAL_TOKEN` gate to `spec/quint/README.md:225-233` and verify each violates `inv`.

---

## Minor

### m1. Token collision and reuse guards in `frontend.rs::authenticated_writer` are assumed by construction of `Cred` without being modeled or documented

- **Location:** `spec/quint/records.qnt:70,118`, `lean/ProvenanceLedger/Records.lean:97-102,190-206`, `spec/quint/README.md:172` (compare `crates/rpl-log-worker/src/frontend.rs:165-216`)
- **Issue:** In `frontend.rs:165-216`, bearer credentials are raw strings matched against every writer's secret plus `SUBMIT_TOKEN` and `SEAL_TOKEN`; `authenticated_writer` explicitly rejects unset/empty writer secrets, tokens shared by ≥2 writers (`count > 1`), and any writer token equal to `SUBMIT_TOKEN` or `SEAL_TOKEN` (`reused`). In `records.qnt` and `Records.lean`, `Cred` is a disjoint sum type (`NoCred | SubmitTok | SealTok | WriterTok(w)`), so cross-route separation and per-writer token uniqueness hold by construction of the type. `spec/quint/README.md:172` does not document this pairwise-distinctness assumption or note that `authenticated_writer`'s runtime collision/reuse checks are abstracted away.
- **Fix:** Either model opaque token values with a secret lookup map and `authenticated_writer`'s `count == 1 && !reused` check, or explicitly state in `spec/quint/README.md:172` and `Records.lean`'s module doc that pairwise distinctness of `SUBMIT_TOKEN`, `SEAL_TOKEN`, and per-writer tokens (enforced at runtime by `frontend.rs::authenticated_writer`) is a modeling assumption.

### m2. `Witness/RecordFormat.lean` misses `field_append` witnesses and omits 3 whole-entry cases from `rustTable`

- **Location:** `lean/ProvenanceLedger/Witness/RecordFormat.lean:7,144-147,201-205,245-288`, `lean/ProvenanceLedger/RecordFormat.lean:359-361`, `lean/README.md:20,87-89`
- **Issue:**
  1. `Witness/RecordFormat.lean:7` and `lean/README.md:20` state "`wit` and `drop_` for every theorem with hypotheses", but `field_append` (`RecordFormat.lean:359-361`, hypotheses `hn` and `hok`) has neither `wit` nor `drop_hn`/`drop_hok`, and `validWriter_nl`, `validContext_nl`, `validIncident_nl`, `validHex64_nl`, and `parseBody_eq_some` have `drop_h` without `wit`.
  2. `Witness/RecordFormat.lean:144-147` and `lean/README.md:87-89` claim `rustTable` checks every case of `every_refusal`'s version, kind, and whole-entry sections in `crates/rpl-tlog/tests/v0_7_0.rs`, but 3 of the 7 whole-entry cases (`v0_7_0.rs:452-461`: `"non-ASCII in a value"`, `"non-ASCII after"`, and `"missing final newline"`) are missing from `rustTable` (`Witness/RecordFormat.lean:201-205`).
- **Fix:** Add `field_append.wit`, `field_append.drop_hn`, `field_append.drop_hok` (and `wit` for the five helper lemmas, or scope the README claim explicitly as `Witness/Time.lean` does), and add the 3 missing whole-entry cases (`withLine 5 bytes!"incident hugging-fäce"`, `example_bytes ++ [0x80]`, `example_bytes.dropLast`) to `rustTable` (updating `#guard rustTable.length == 64`).

### m3. `encode_injective` carries a redundant hypothesis `h₂`

- **Location:** `lean/ProvenanceLedger/RecordFormat.lean:576-580`, `lean/ProvenanceLedger/Witness/RecordFormat.lean:323-331`
- **Issue:** `encode_injective` assumes both `h₁ : valid r₁ = true` and `h₂ : valid r₂ = true`, so neither can be individually dropped via `weaken%` (as `Witness/RecordFormat.lean:323-325` notes, falling back to a hand-written `drop_valid`). Because a valid `r₁`'s encoding has exactly 8 `\n` bytes, `h₁` alone forces `r₂` to have no `\n` in any field and therefore `r₁ = r₂`.
- **Fix:** Drop `h₂` from `encode_injective` (proving `r₁ = r₂` from `h₁` and `encode r₁ = encode r₂`) and replace `drop_valid` with `weaken% encode_injective h₁` — or document the intentional symmetry in `RecordFormat.lean:575` alongside `Witness/RecordFormat.lean:323-325`.

---

## Nit

### N1. `.github/workflows/quint.yml` replays 9 of the 14 `records.qnt` vacuity witnesses from `spec/quint/README.md`

- **Location:** `.github/workflows/quint.yml:84-92`, `spec/quint/README.md:207-223`
- **Issue:** `spec/quint/README.md:207-223` documents 14 violating vacuity witnesses (6 on `records_closed`, 8 on `records_open`), while `.github/workflows/quint.yml:84-92` replays 9 (omitting `wit_record`, `wit_twoWriters`, `wit_seal`, `wit_nudge`, `wit_sealAfterRecord` on `records_open`). Each takes <100 ms on the Rust backend.
- **Fix:** Add the remaining 5 `check_wit records_open ...` lines (with the seeds already in `spec/quint/README.md:215-220`) to `.github/workflows/quint.yml` for 1-to-1 parity.

### N2. `Records.lean` non-record entries use `kind := some ""` instead of `none`

- **Location:** `lean/ProvenanceLedger/Records.lean:136-138`, `lean/ProvenanceLedger/Witness/Records.lean:70`
- **Issue:** `genesisEntry`, `sealEntry`, `nudgeEntry`, and `opaqueE` set `kind := some ""`, whereas `RecordFormat.abstractOf` sets `kindAbs b = none` for every entry with `head ≠ .recV1`. Harmless because `classify` ignores `kind` when `head ≠ .recV1`, but inconsistent with `abstractOf`.
- **Fix:** Use `none` for `kind` in `genesisEntry`, `sealEntry`, `nudgeEntry`, and `opaqueE`.

### N3. `RecordVectors.lean` discards `leaf_hash` without checking its byte length or rejecting duplicate/extra keys

- **Location:** `lean/RecordVectors.lean:67-80`
- **Issue:** `RecordVectors.check` decodes `leaf_hash` via `unhex` and discards it (`let _ ← unhex ...`) without checking `length == 32`, and `v.fields.lookup` silently ignores duplicate or unknown keys. (Rust's `record_test_vectors` already checks the file byte-for-byte, so this is purely defensive.)
- **Fix:** Assert `lh.length == 32` and check that each vector has the exact 6 expected keys (`writer`, `context`, `incident`, `commitment`, `entry`, `leaf_hash`).

# Review: seal records (D57, A′) and `POST /seal` (branch `rust/seal-records`, head `1e9e9e9`)

You are Neon, a cross-model reviewer. Review adversarially the diff `git diff origin/main...HEAD` (four commits): `rpl-tlog` 0.4.1, `rpl-ops` 0.1.1 and `rpl-log-worker` 0.2.0. This code turns a log's RFC 3161 timestamps into seals that third parties rely on, in a public transparency log, so be thorough.

**Read first:**
- `SPEC.md` v0.3.4: §7.2's Attestations bullet ("Only the seal record counts (D57)"), §7.1, §7.3, §7.8, O23, and D53–D58 in §22.
- `docs/reviews/spec-v0.3.4/CONFIRM.md` §1, your own adversarial checklist for this design.
- The normative format docs at the top of `crates/rpl-tlog/src/seal.rs`.

**The design (the CTO's A′; don't relitigate it):**
- A seal record is one log entry. It carries `S`'s checkpoint, its tokens, and a kind-3 composite log signature over a note that lists the tokens' hashes.
- The first valid record per size counts, sizes strictly increase, and a seal is final once a mirrored `M` covers its record.

**Decisions the orchestrator made in this build:**
- (a) `/add-entry` refuses any body starting with `rpl-seal-record/`. Without this, anyone could replay a valid record and make it look like operator misbehaviour. Spec v0.3.5 will state it.
- (b) The worker persists a seal floor before the record enters the pool, and serialises `/seal` (a concurrent request gets 409).
- (c) Only scanner-counted seals carry times (`AttestedTimes`). `SealRecord::verify` returns `VerifiedSealRecord`, which has no times.
- (d) Every structural defect under a valid kind-3 signature raises an alarm. A structurally sound record whose tokens don't reach `P_k_tsa` is Ignored without an alarm, because verifiers may later tighten.

**Attack it.** Look especially for:
1. **Framing.** Can anyone other than the operator make a scanner raise an alarm, which is evidence of operator misbehaviour? Cover replay via `/add-entry`, prefix variants, entries that parse differently, the alarms on bytes the signature doesn't cover (token mismatch, broken framing), and genesis-like entries.
2. **Suppression.** Can the operator make an honest verifier count a record it shouldn't, or skip one it should? Cover ordering, floor edge cases, `scan_tiles` completeness, and `MissingTile` handling.
3. **Worker monotonicity.**
   - `SealGate` across awaits;
   - the order of the floor write and the pool add;
   - crash and restart;
   - Durable Object storage semantics: Azul's storage, output gates;
   - the batcher bypass;
   - the dedup cache;
   - two Worker isolates.
4. **The root check in the Worker.** Is `TileSet::root_at` authenticated against the Worker's own checkpoint, and correct at every size, including the partial tiles and the size equal to the tree?
5. **Parsing.** Check strictness and malleability: two encodings of one record, base64 canonicality, `\r`, length overflow, `n` against the note's `n`, and the total-size arithmetic.
6. **Validity rules against §7.2.** Check `0 < size(S) ≤ i`, the token cap, first valid per authority, the phase check and the binding.
7. **Finality and times.** Can an uncounted record leak times anywhere? Is `receipt_status` on a counted seal correct?
8. **Auth.** Is `SEAL_TOKEN` compared in constant time and closed when unset? Is it separate from `SUBMIT_TOKEN`? Can submit-token holders reach `/seal`?
9. **TEST-ONLY material.** The fixture private keys are committed in a public repo. Could any production path load them? Check `rpl-ops --test-only-tsa-dir` and the example.
10. **Tests and docs.** Missing tests for any of the above; misleading docs.

`cargo` may not have network access in your sandbox. If `cargo test --offline` fails for that reason, review by reading.

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor or nit, each with file:line, a concrete failure scenario and a concrete fix;
- a short section on what you checked and found sound.

Don't edit other files. Don't push.

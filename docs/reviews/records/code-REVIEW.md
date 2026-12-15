# Cross-Model Review: First Record Kind (`rpl-record/v1`, `assessment-commitment/1`)

**Verdict: Request changes**

The core record format (`rpl-tlog`), sequencer route (`rpl-log-worker`), seal-scan/publisher integration (`rpl-publisher`), deployment runbook (`docs/DEPLOY.md`), and public-repo hygiene are unusually clean and well-tested. However, there are **two Major input-handling bugs in `rpl-verify`** that can cause the verifier to pass an assessment it should reject or flag, plus a few Minor contract/code/doc fixes worth landing before merge.

---

## Findings

### Blocker

None.

### Major

1. **`rpl-verify` silently drops `incident.assessment.revealedAt` when `incident.revealedAt` is `null`, and ignores disagreements between the two**
   - **Where:** `crates/rpl-verify/src/input.rs:444-446`, `crates/rpl-verify/src/input.rs:486-507` (contract: `crates/rpl-verify/README.md:116`)
   - **Issue:** In `parse()`, the served-incident branch does:
     ```rust
     let view = field(inc, "assessment", &format!("{name}: incident"))?;
     let ra = inc.get("revealedAt").or_else(|| view.get("revealedAt"));
     ```
     - If `incident` carries `"revealedAt": null` while `incident.assessment` carries `"revealedAt": "<RFC 3339>"`, `inc.get("revealedAt")` returns `Some(&Value::Null)`, so `.or_else(...)` never runs and `view.revealedAt` is discarded (`revealed_at = None`). `rpl-verify` then falls back to `RevealSource::LatestSubmission`, granting the third submission the `Revealing` exemption (`exit 0`) even when `E > view.revealedAt` — passing an incident it should mark `not-proven` (`exit 4`) or `fail` (`exit 3`).
     - If both `incident.revealedAt` and `incident.assessment.revealedAt` are present and disagree (or `view.revealedAt` has a non-string type while `incident.revealedAt` is a string), `incident.revealedAt` silently wins instead of returning `InputError`, contradicting `crates/rpl-verify/README.md:116` ("all present must agree") and inconsistent with the assessment-level check at `input.rs:498-507`.
   - **Fix:** After verifying `view` is an object, parse both with `reveal_field`:
     ```rust
     let inc_ra = reveal_field(inc, "revealedAt", &format!("{name}: incident"))?;
     let view_ra = reveal_field(view, "revealedAt", &at)?;
     let revealed_at = match (inc_ra, view_ra) {
         (Some(a), Some(b)) if differ(&a, &b) => {
             return err(format!("{at}: two different reveal times"));
         }
         (a, b) => a.or(b),
     };
     ```
     Add regression tests in `crates/rpl-verify/tests/inputs.rs` for `incident.revealedAt: null` + non-null `assessment.revealedAt`, and for disagreeing `incident.revealedAt` vs `assessment.revealedAt`.

2. **`rpl-verify` lets a served assessment with non-null `provenance` and `"commitment": null` bypass the served-commitment check and pass**
   - **Where:** `crates/rpl-verify/src/input.rs:269-282`, `crates/rpl-verify/src/input.rs:328-332`, `crates/rpl-verify/src/verify.rs:574-582` (contract: `crates/rpl-verify/README.md:124`)
   - **Issue:** In `served_assessment()`, `no_provenance` is `true` only when `provenance` itself is `null`. If `provenance` is a JSON object with `"commitmentVersion": 1` and `"commitment": null`, then `served_commitment` is `None`. At `input.rs:275-279`,
     ```rust
     } else if served_commitment
         .as_deref()
         .is_some_and(|c| parse_commitment_hex(c).is_none())
     {
         Err(Uncheckable::MalformedCommitment)
     ```
     evaluates to `false` for `None`, so `assessment()` recomputes `Ok(commitment)` instead of `Err(Uncheckable::...)`. Then `verify.rs:574-575` (`if let Some(served) = &a.served_commitment && ...`) skips comparing against the served commitment. If the recomputed commitment exists in the log, the assessment passes as `committed-before-reveal` (`exit 0`), violating `README.md:124` (`.commitment`: "64 lowercase hex digits (else `uncheckable`)").
   - **Fix:** In `input.rs:275-279`, require `served_commitment` to be present and valid 64-lowercase-hex whenever `!f.no_provenance`:
     ```rust
     } else if served_commitment.is_none() {
         Err(Uncheckable::NoCommitment) // or MalformedCommitment
     } else if served_commitment
         .as_deref()
         .and_then(parse_commitment_hex)
         .is_none()
     {
         Err(Uncheckable::MalformedCommitment)
     ```
     Add a test in `crates/rpl-verify/tests/inputs.rs` (`uncheckable_assessments`) setting `provenance.commitment = Value::Null`.

### Minor

3. **`docs/RECORDS.md` §3 omits `first_attempt_started` from the persisted per-assessment fields and leaves batch Merkle-proof checking unstated**
   - **Where:** `docs/RECORDS.md:92-94`, `docs/RECORDS.md:101-115`, `docs/RECORDS.md:126-134`
   - **Issue:**
     - The retry-safe issuance bound `first_attempt_started − P_clock_skew ≤ sequenced_at ≤ now + P_clock_skew` is sound: a backdated `sequenced_at` only tightens `merge_deadline` against the log (no guarantee reads `sequenced_at` for existence), while preventing `|sequenced_at − now| ≤ skew` from falsely rejecting valid receipts returned on retries or `GET /receipt`. However, §2 requires retries to survive the original Worker request via a cron sweep, while the storage table in §3 (`docs/RECORDS.md:128-134`) does not persist `first_attempt_started` (nor state that `submitted_at` may be used as the persisted lower bound across Worker invocations).
     - §3 lines 101-107 say the platform parses the receipt and checks header + batch-note fields "without verifying signatures", without stating whether it also omits the batch Merkle inclusion proof (`entry_hash` → `batch_root`) and signature-line presence.
   - **Fix:** Add `rpl_first_attempt_at` (recorded before the first `POST /add-record`) to the §3 table, or explicitly specify `submitted_at` as the lower bound for cron retries; and explicitly note whether the batch Merkle proof is verified at issuance (cheap SHA-256) or deferred to relying parties alongside signatures.

4. **`rpl-verify` deduplication can drop a differing `served_commitment` across input files, and `group()` silently drops empty served incidents**
   - **Where:** `crates/rpl-verify/src/input.rs:483-485`, `crates/rpl-verify/src/input.rs:558-571`
   - **Issue:**
     - `group()` deduplicates assessments across files solely by canonical payload (`(Some(x), Some(y)) => x == y`), ignoring `served_commitment`. If one input carries the true `served_commitment` and a second carries a tampered `served_commitment` for the same payload, the second is silently dropped instead of surfacing `Verdict::Mismatch`.
     - If multiple `--assessments` files are passed and one served file has `revealed: true, assessments: []`, `parse()` accepts it and `group()` silently drops it (incidents are only created inside `for a in p.assessments`).
   - **Fix:** In `input.rs:562`, require `x == y && a.served_commitment == b.served_commitment` before dropping a duplicate. In `input.rs:483-485`, reject an empty `view.assessments` array with an `InputError`.

5. **Root `README.md` still states `rpl-tlog` is at `v0.6.0`**
   - **Where:** `README.md:18`
   - **Issue:** `Cargo.toml:16` and `crates/rpl-tlog/src/lib.rs:48` bumped `rpl-tlog` to `0.7.0`, but `README.md:18` still reads `It is at v0.6.0:`.
   - **Fix:** Update `README.md:18` to `v0.7.0` and mention records (`rpl-record/v1`, `assessment-commitment/1`).

6. **`record.rs` doc comment says readers "never fail on" a malformed record, contradicting `rpl-verify`**
   - **Where:** `crates/rpl-tlog/src/record.rs:129`, `crates/rpl-tlog/src/record.rs:790`
   - **Issue:** Both lines say "never fail on it" / "never a reason to fail", whereas `review/RECORDS-FORMAT.md:83` intended "never crash on it", and `docs/RECORDS.md:177` + `crates/rpl-verify/src/verify.rs:67-69` explicitly fail the verification run (`exit 3`) on any malformed record (O28).
   - **Fix:** Reword both comments to "never crash/panic on it" (and note that verifiers relying on record counts fail the check on it).

### Nit

7. **Runbook R0 runs `check-mirror` without pulling the local mirror clone first**
   - **Where:** `docs/DEPLOY.md:860-865`
   - **Issue:** R5 (`docs/DEPLOY.md:986`) pulls `$SECRETS/mirror-production` before `check-mirror`, but R0 does not. If the local clone is behind, R5's check `# 0, with one more counted seal than in R0` compares against a stale baseline.
   - **Fix:** Add `git -C "$SECRETS/mirror-production" pull --ff-only` before `check-mirror` in R0.

8. **Unbounded `\n` scan in `Record::from_bytes` / `kind_line` before checking length**
   - **Where:** `crates/rpl-tlog/src/record.rs:614-617`, `crates/rpl-tlog/src/record.rs:650-652`
   - **Issue:** `from_bytes` scans the entire input slice for `\n` before checking `MAX_RECORD_LEN`, even though a valid version suffix is at most 10 bytes (`v` + 9 digits) and a valid `kind` line is at most 78 bytes. Current callers bound entries (`max_record_body()` on `/add-record`, `u16` in tiles), so this is not exploitable today, but bounding the search window avoids unnecessary scans on arbitrary slices.
   - **Fix:** Search only `&after_prefix[..after_prefix.len().min(1 + MAX_VERSION_DIGITS + 1)]` and the analogous 79-byte prefix in `kind_line`.

9. **Overflow of `T_late + 1 s + clock_skew_ms` reports "the seal carries no attested time"**
   - **Where:** `crates/rpl-verify/src/verify.rs:725-736`
   - **Issue:** In `time_verdict()`, `checked_add` overflow collapses into `bound = None`, producing the same detail message as a seal without `t_late_ms`. Fails closed to `NotProven`, so safe, just slightly misleading if `--clock-skew-ms` is huge.
   - **Fix:** Match `s.t_late_ms` separately from `checked_add` overflow so overflow reports an out-of-range clock skew.

---

## Checklist Verification Summary

1. **Format (`crates/rpl-tlog/src/record.rs`, `tests/vectors/record-v1.txt`):** Strict and canonical (`from_bytes(b) == Ok(r)` implies `r.to_bytes() == b`, and `from_bytes(&r.to_bytes()) == Ok(r)`). All grammars match the design (no uppercase hex, leading zeros, `\r`, non-ASCII, extra whitespace, or trailing bytes). `classify` is total and its classes are disjoint (compile-time prefix disjointness and genesis-byte assertions at `record.rs:208-216`); `UnknownRecordVersion` requires exact `rpl-record/v<N>\n` (`N != 1`), `UnknownRecordKind` requires a well-formed `kind` line, everything else under `rpl-record/` is `MalformedRecord`. Envelope is forward-compatible for later versions and kinds.
2. **Nothing that could ever need removal:** Record holds only fixed enum/grammar-constrained fields (`kind`, `tier`, `writer`, `context`, public `incident` slug, `commitment-version`, 64-hex salted `commitment`). No personal data, answers, salt, task ID, or free text. Public-slug review is documented as a residual (`docs/RECORDS.md:193-194`).
3. **Route (`crates/rpl-log-worker/src/frontend.rs`, `config.rs`, configs):** `POST /add-record` returns `404` in external-genesis mode; checks auth before reading the body; requires exactly one `Authorization: Bearer` header; compares SHA-256 digests in constant time across every configured writer with no early exit (`subtle::ConstantTimeEq` + `ConditionallySelectable`); unset/empty secrets fail closed; `SUBMIT_TOKEN`/`SEAL_TOKEN` never open it; duplicate secret names and reserved secret names are rejected at build/startup (`config.rs:232-272`), and shared/reused secret *values* are refused per request in `frontend.rs:176-215` (appropriate for Cloudflare Workers, where `env` secrets are unavailable in `#[event(start)]`). Body bounded to `min(1024, max_entry_size)`, strictly parsed and re-encoded via `record.to_bytes()`, scope-checked (`403`), then sequenced via the shared `sequence_and_receipt` path. `POST /add-entry` refuses `rpl-record/`, `rpl-seal-record/`, and `rpl-seal-nudge/` in RPL mode. Logs and `400` responses never leak tokens or body content.
4. **Seal scan and publisher (`rpl-tlog/src/seal.rs`, `rpl-publisher`):** `SealScanner` ignores records completely. `check_mirror_scan` shares `verify_mirror` with `check_mirror_with_state`, keeping `check-mirror`'s verdicts byte-for-byte identical. The `scan_state_verifier()` bump (`rpl-tlog/0.6.0` → `0.7.0`) and required `bootstrap-worker-state` before a future publisher redeploy are documented accurately in `lib.rs`, changelogs, and `docs/DEPLOY.md` R7.
5. **Verifier (`crates/rpl-verify`):** Canonical JSON (`canonical.rs`) matches RFC 8785 / `JSON.stringify` (including UTF-16 code-unit key sort and refusals of floats/`-0`/unsafe integers/lone surrogates). `E = T_late + 1 s + P_clock_skew ≤ revealed_at` matches `rpl_tlog::time::committed_before` across all `u64` inputs. Scan rejects any alarm, fork, or unverified mirror (`no verdict`, exit 3); malformed records fail the run (`exit 3`); per-incident count includes all writers in the context; operator receipt times are verified under the genesis policy and strictly informational. **Two input-parsing bugs found (Major #1 and #2 above).**
6. **Contract (`docs/RECORDS.md`):** Retry-safe receipt bound is sound (with Minor #3 to persist `first_attempt_started` or specify `submitted_at`). Deferring PQ receipt-signature verification to relying parties is acceptable for the pilot given single-operator internal service binding, verbatim receipt storage, and documented residual (§3, §6). The reveal-hold recommendation (`max(merge_deadline) + 5 min`) is sound under normal operation (5 min covers TSA `T_late − T_ckpt` spread and clock skew; note that during an O9a outage a wall-clock hold reveals without a mirrored seal, making the mirror-reading hold a worthwhile follow-up as noted in §4).
7. **Runbook (`docs/DEPLOY.md` R0–R7):** Safe ordering (secret before deploy, 5-min DO rollout wait, read-only/refusal checks before optional smoke record), tokens handled via `0600` files and `curl -K -` (never CLI args or printed), permanence of R5's smoke record prominently stated, rollback and immediate stop (`secret delete WRITER_TOKEN_PLATFORM`) accurate. (Nit #7 for `git pull` in R0.)
8. **Tests & tooling:** Ran `cargo --config review/vendor-config.toml clippy --workspace --all-targets --offline -- -D warnings`, `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --target wasm32-unknown-unknown --offline -- -D warnings`, `cargo --config review/vendor-config.toml test -p rpl-tlog -p rpl-verify --offline`, and `cargo --config review/vendor-config.toml test -p rpl-log-worker -p rpl-publisher --lib --offline`: all passed with zero warnings. Test coverage is strong (including single-byte mutation fuzzing for canonicity and Python-generated commitment vectors), with regression tests needed for Major #1 and #2.
9. **Docs, changelogs, versions:** Crate versions and dependencies are consistent across all `Cargo.toml` files and changelogs (`rpl-tlog` 0.7.0, `rpl-log-worker` 0.6.0, `rpl-publisher` 0.2.3, `rpl-publisher-worker` 0.2.1, `rpl-ops` 0.2.1, `rpl-verify` 0.1.0), except `README.md:18` (Minor #5) and `record.rs` doc wording (Minor #6).
10. **Public-repo hygiene:** Verified across the entire diff outside `review/`: no private details, no personal names/emails, and no occurrence of the term the contract forbids.

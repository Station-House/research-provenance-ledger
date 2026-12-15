# Confirmation Review: First Record Kind (`rpl-record/v1`, `assessment-commitment/1`)

**Verdict: Approve**

Reviewed commit `a31420b` ("fix round 1") against `review/REVIEW.md`, `review/FIX-REPORT-code.md`, and the independent Claude-review fixes. All nine findings from `review/REVIEW.md` are properly fixed with regression tests, and adversarial review of both those fixes and the Claude-review fixes found no regressions, no new bypasses, and no code/doc discrepancies.

---

## Status of Prior Findings (`review/REVIEW.md`)

1. **Major #1 — `incident.revealedAt: null` masking `incident.assessment.revealedAt` and ignoring disagreements:** **Fixed.**
   - Checked `crates/rpl-verify/src/input.rs:445-451, 498-506`. Both `incident.revealedAt` and `incident.assessment.revealedAt` are now read via `reveal_field` (`null` → `None`, non-string → `InputError`), disagreements return `InputError`, and `a.or(b)` preserves whichever is non-null.
   - Regression-tested across all seven combinations in `incident_and_view_reveal_times` (`crates/rpl-verify/tests/inputs.rs:349-385`).

2. **Major #2 — Non-null `provenance` with `"commitment": null` bypassing served-commitment verification:** **Fixed.**
   - Checked `crates/rpl-verify/src/input.rs:275-283`. Now checks `served_commitment.as_deref().and_then(parse_commitment_hex).is_none()`, returning `Err(Uncheckable::MalformedCommitment)` (`Verdict::Uncheckable`, exit 3) whenever provenance is present without a valid 64-lowercase-hex commitment. Export rows with `commitment: null` still set `no_provenance = true` and hit `Uncheckable::NoCommitment` first.
   - Regression-tested in `provenance_without_a_commitment_is_uncheckable` (`crates/rpl-verify/tests/inputs.rs:389-396`).

3. **Minor #3 — `docs/RECORDS.md` missing `first_attempt_started` persistence and batch Merkle-proof note:** **Fixed.**
   - Checked `docs/RECORDS.md:101-103, 121-123, 129-136, 142`. `rpl_first_attempt_at` is persisted before the first `POST /add-record`, never modified, listed in the storage table, and read back on every attempt (including cron retries). §3 explicitly notes that both signatures and the batch inclusion proof are left to relying parties and explains why.

4. **Minor #4 — `group()` deduplication ignoring differing `served_commitment` and silently dropping empty served views:** **Fixed.**
   - Checked `crates/rpl-verify/src/input.rs:493-495` (refuses empty `view.assessments` with `InputError`) and `input.rs:581` (deduplicates on `x == y && a.served_commitment == b.served_commitment`, retaining mismatched served commitments to fail as `Verdict::Mismatch`).
   - Regression-tested in `a_differing_served_commitment_is_kept` and `a_revealed_view_without_assessments_is_refused` (`crates/rpl-verify/tests/inputs.rs:400-438`).

5. **Minor #5 — Stale `v0.6.0` in root `README.md`:** **Fixed.**
   - Checked `README.md:18`: updated to `v0.7.0` with records (`rpl-record/v1`, `POST /add-record`, `assessment-commitment/1`, `docs/RECORDS.md`).

6. **Minor #6 — Contradictory "never fail on" wording in `crates/rpl-tlog/src/record.rs`:** **Fixed.**
   - Checked `crates/rpl-tlog/src/record.rs:131-133, 827-828`: updated to "never crash or panic on it" and explicitly notes that counting verifiers (`rpl-verify`) fail their check on malformed records. Also adds the "Skipped isn't vouched for" note (`record.rs:136-140`).

7. **Nit #7 — Missing `git pull` before `check-mirror` in `docs/DEPLOY.md` R0:** **Fixed.**
   - Checked `docs/DEPLOY.md:863`: `git -C "$SECRETS/mirror-production" pull --ff-only` now runs before `check-mirror`.

8. **Nit #8 — Unbounded `\n` scan in `Record::from_bytes` / `kind_line`:** **Fixed.**
   - Checked `crates/rpl-tlog/src/record.rs:621-653, 687`. `newline_within` bounds searches to `MAX_VERSION_LINE = 11` (`v` + 9 digits + `\n`, index 0..=10) and `MAX_KIND_LINE = 79` (`kind ` + 63 + `/` + 9 + `\n`, index 0..=78). Verified boundary arithmetic (no off-by-one) and tested via `line_searches_are_bounded` and the 79- vs 80-byte vectors in `record-classify-v1.txt`.

9. **Nit #9 — Overflow detail message in `time_verdict()`:** **Fixed.**
   - Checked `crates/rpl-verify/src/verify.rs:785-802`. Missing `t_late_ms` and `checked_add` overflow are now handled separately with distinct messages, both failing closed to `Verdict::NotProven`. Tested in `an_overflowing_bound_names_the_skew`.

---

## Adversarial Audit of Additional Changes (Claude-Review Fixes)

- **Unreadable records keep `rpl-verify` from passing (`verify.rs:78-136, 362-376`, `text.rs:56-68, 99-115`):** Verified that `UnknownRecordVersion`, `UnknownRecordKind`, and any non-checked `Record` variant are collected into `LogRecords::unknown`, serialized in `Report::unknown` alongside `unknown_records`, printed as `UNREADABLE RECORD`, and cap the exit code at `4` (never `0`) while anomalies and incident failures still return `3`. `kind` is guaranteed lowercase ASCII `<name>/<version>` by `valid_kind`. No bypass found.
- **Future `revealed_at` / `submitted_at` rejection (`verify.rs:446-460, 641-651`):** Verified that an explicit `revealed_at > now_ms.saturating_add(clock_skew_ms)` fails the incident (`exit 3`), and any `submitted_at > now_ms.saturating_add(clock_skew_ms)` adds `Verdict::SubmittedInFuture` (`fails() == true`, `exit 3`), which takes precedence over `missing_pending` so a forged future timestamp cannot keep a missing entry permanently `Pending` or push the default reveal time into the future. Checked saturation arithmetic (`saturating_add` avoids wrap-around).
- **Qualification of `revealing` in `crates/rpl-verify/README.md:26-34`:** Clearly states that `revealing` proves existence only by `E ≤ submitted_at + P_mmd + P_reveal_margin`, not before the reveal, and matches `verify.rs`.
- **Reveal hold with mirror-head stall check (`docs/RECORDS.md:160-200`):** Requires both `now ≥ max(merge_deadline) + P_reveal_margin` and `mirror_head.size > max(rpl_leaf_index)`, holding and alerting during a stall. The doc accurately and transparently documents the remaining in-flight-seal edge case (covered by O9a; verifier reports `not-proven`, never `pass`) and strict line-1/line-2 parsing of the mirror checkpoint file.
- **Alert Worker `IGNORED_KINDS` for unset writer tokens (`frontend.rs:157, 189-194`, `rpl-alert-worker/src/classify.rs`, `wrangler.jsonc`, `docs/DEPLOY.md` R3/R7):** Checked that `writer token is unset (<SECRET>, writer <w>): ...` maps cleanly to kind `writer token is unset` for every writer, matches `IGNORED_KINDS` in production and dev (staging still pages), and `docs/DEPLOY.md` R3 safely deploys `rpl-alert` before `rpl-log` 0.6.0.
- **Dropped production `403` probe (`docs/DEPLOY.md:939-958`) & reserved `rpl-smoke-test` slug (`docs/RECORDS.md` §1/§6, `docs/DEPLOY.md` R5):** Good safety improvement; R4 now sends only inputs that cannot parse or authenticate as a valid record, eliminating any risk of an accidental permanent append during deployment verification.
- **Classification vectors (`crates/rpl-tlog/tests/vectors/record-classify-v1.txt`):** 46 vectors covering all 7 classes and every boundary case (CRLFs, leading zeros, 10-digit/2000-digit versions, 79- vs 80-byte kind lines, over-length 1025-byte records, genesis format bytes, prefix lookalikes), checked by both Rust (`record_classification_vectors`) and Lean CI.
- **Secret-vs-`vars` documentation (`crates/rpl-log-worker/README.md:247-253`):** Accurately documents the `workers-rs` 0.8.5 `Env::secret` behavior and instructs operators never to place token names in `vars`.

---

## Verification Run

All offline checks passed with zero warnings or failures:
- `cargo --config review/vendor-config.toml clippy --workspace --all-targets --offline -- -D warnings`
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker -p rpl-alert-worker --target wasm32-unknown-unknown --offline -- -D warnings`
- `cargo --config review/vendor-config.toml test -p rpl-tlog --test v0_7_0 --offline` (15 passed)
- `cargo --config review/vendor-config.toml test -p rpl-verify --offline` (all unit, `inputs`, `evaluate`, and `e2e` tests passed)
- `cargo --config review/vendor-config.toml test -p rpl-log-worker -p rpl-alert-worker --lib --offline` (all passed)
- `cargo --config review/vendor-config.toml test -p rpl-alert-worker --test replay --offline` (passed)
- `cargo fmt --all --check` (clean)
- Hygiene scan across `HEAD~1..HEAD` outside `review/` (no private details or forbidden phrase).

## Remaining or New Findings

None.

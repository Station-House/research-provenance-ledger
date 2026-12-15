# Review: the first record kind, assessment commitments (Rust and docs)

You are Neon, a cross-model reviewer. Review `git diff base...HEAD` (the `base` commit is `main`
before this work; `HEAD` is the branch). The design is `review/RECORDS-FORMAT.md` (the shared
normative design the builders worked from; where the code deliberately refined it, the module docs
and `docs/RECORDS.md` say so). Read `docs/RECORDS.md` (the platform contract), then
`crates/rpl-tlog/src/record.rs`, then the rest.

Context: a platform runs blinded incident assessments (at most three per incident, revealed when
the third arrives). At submission it computes a salted SHA-256 commitment to each assessment and
appends it to this log through a new validated route, so after the reveal anyone can check the
answer was fixed before the reveal. Decided by the CTO: a per-writer bearer token on a validated
`POST /add-record` route, called through a Cloudflare service binding (`SUBMIT_TOKEN` stays unset,
so `/add-entry` stays closed in production); the public incident slug in clear; no task or
assessment id; ship before the full legal review. Everything else is the orchestrator's reading
and open to challenge.

Dependencies are vendored: use `cargo --config review/vendor-config.toml <cmd> --offline`. You may
run tests and clippy (`--all-targets`, and `--target wasm32-unknown-unknown` for `rpl-log-worker`
if installed). Don't run the e2e scripts or anything that opens ports; the builders ran them.

Review it as an adversary would. Check:

1. **The format** (`record.rs`, `tests/vectors/record-v1.txt`): is the parser strict and
   canonical (exactly one encoding per record; no case, whitespace, leading-zero, `\r`,
   non-ASCII or trailing-byte variants accepted)? Are the grammars right? Is `classify` total and
   are its classes disjoint and correctly ordered (seal record, seal nudge, record, unknown
   version only for a well-formed `rpl-record/v<N>\n` with N ≠ 1, unknown kind only for a
   well-formed kind line, malformed otherwise, other)? Can anything in the log be a record and a
   log-level entry at once? Is the envelope extensible for later kinds without breaking readers?
2. **Nothing that could ever have to be removed:** can any field carry personal data or free text?
3. **The route** (`rpl-log-worker`, `frontend.rs`, config): authentication (exactly one header,
   constant time over every writer, no early exit leaking which writer, unset secrets fail closed,
   `SUBMIT_TOKEN`/`SEAL_TOKEN` never open it, shared or reused token values refused at startup),
   body bounds, strict parse, writer/kind/context checks, then the same sequencing, receipts,
   dedup and error codes as `/add-entry`; RPL mode only (404 under an external genesis);
   `/add-entry` refusing `rpl-record/`. Any path where an unvalidated `rpl-record/` entry, a seal
   record or a nudge can enter the log? Logging never leaks a token or the body?
4. **The seal scan and publisher:** records ignored (never counted, never an alarm); the
   `check_mirror_scan` refactor in `rpl-publisher` keeps `check-mirror`'s verdicts exactly; the
   verifier-line change and its documented consequence (bootstrap before a publisher redeploy).
5. **The verifier** (`crates/rpl-verify`): canonical JSON (RFC 8785 as `JSON.stringify` writes
   it; UTF-16 key order; refusals), commitment recomputation from both input shapes, the scan
   (no verdict on any alarm, fork or unverified mirror), first seal and `T_late`, the bound
   `E = T_late + 1 s + skew ≤ revealed_at`, the verdicts (pass, pending, not proven, revealing,
   fail, uncheckable), the per-incident count, malformed-record handling, exit codes, and the
   README's claims of what it proves and doesn't. Could it ever pass something it shouldn't?
6. **The contract** (`docs/RECORDS.md`): are the receipt checks at issuance sound (in particular
   the bound `first_attempt_started − skew ≤ sequenced_at ≤ now + skew` used instead of
   `|sequenced_at − now| ≤ skew` for receipts returned on retries)? Is leaving receipt-signature
   verification to relying parties acceptable as argued? Is the reveal-hold recommendation right?
7. **The runbook** (`docs/DEPLOY.md`, the new records section R0–R7): safe ordering, checks after
   each step, secret handling, rollback; the production smoke record's permanence stated.
8. **Tests:** do they prove the above? Missing cases?
9. **Docs and changelogs** accurate; versions consistent.
10. **Public-repo hygiene:** no private details; a term the contract forbids must not appear.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker,
Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Commit only
that file. Don't push.
